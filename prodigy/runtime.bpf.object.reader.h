#pragma once

// Reads the maps an eBPF object declares, without libbpf, so Mothership can
// compare two bundles on macOS. It covers what runtime.bpf.map.layout.h needs:
// a little-endian ELF64 file, its BTF types and its BTF-defined .maps. The
// names and results match libbpf's, and prodigy_runtime_bpf_map_layout_unit
// compares both readers over real objects. Anything malformed or unknown is
// refused, never guessed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ProdigyBPFObjectReader {

enum Kind : uint32_t {
  integer = 1, pointer = 2, array = 3, structure = 4, unionKind = 5, enumeration = 6, forward = 7, alias = 8,
  volatileKind = 9, constant = 10, restrictKind = 11, function = 12, prototype = 13, variable = 14, dataSection = 15,
  floating = 16, declarationTag = 17, typeTag = 18, enumeration64 = 19,
};

// The on-disk BTF records.
struct btf_type {
  uint32_t name_off, info;
  union { uint32_t size, type; };
};
struct btf_member { uint32_t name_off, type, offset; };
struct btf_array_record { uint32_t type, index_type, nelems; };
struct btf_enum_record { uint32_t name_off; int32_t val; };
struct btf_enum64_record { uint32_t name_off, low, high; };
struct btf_decl_tag_record { int32_t component_idx; };
struct btf_section_entry { uint32_t type, offset, size; };

struct btf {
  std::vector<uint32_t> words; // the type section, aligned
  std::string strings;
  std::vector<const btf_type *> types; // by ID; 0 is void
};

inline uint32_t kindOf(const btf_type *type) { return (type->info >> 24) & 0x1f; }
inline uint16_t btf_vlen(const btf_type *type) { return uint16_t(type->info); }
inline bool btf_is_int(const btf_type *type) { return kindOf(type) == integer; }
inline bool btf_is_ptr(const btf_type *type) { return kindOf(type) == pointer; }
inline bool btf_is_array(const btf_type *type) { return kindOf(type) == array; }
inline bool btf_is_struct(const btf_type *type) { return kindOf(type) == structure; }
inline bool btf_is_union(const btf_type *type) { return kindOf(type) == unionKind; }
inline bool btf_is_enum(const btf_type *type) { return kindOf(type) == enumeration; }
inline bool btf_is_enum64(const btf_type *type) { return kindOf(type) == enumeration64; }
inline bool btf_is_decl_tag(const btf_type *type) { return kindOf(type) == declarationTag; }
inline const btf_member *btf_members(const btf_type *type) { return reinterpret_cast<const btf_member *>(type + 1); }
inline const btf_array_record *btf_array(const btf_type *type) { return reinterpret_cast<const btf_array_record *>(type + 1); }
inline const btf_enum_record *btf_enum(const btf_type *type) { return reinterpret_cast<const btf_enum_record *>(type + 1); }
inline const btf_enum64_record *btf_enum64(const btf_type *type) { return reinterpret_cast<const btf_enum64_record *>(type + 1); }
inline uint64_t btf_enum64_value(const btf_enum64_record *entry) { return (uint64_t(entry->high) << 32) | entry->low; }
inline const btf_decl_tag_record *btf_decl_tag(const btf_type *type) { return reinterpret_cast<const btf_decl_tag_record *>(type + 1); }
inline uint32_t integerWord(const btf_type *type) { return *reinterpret_cast<const uint32_t *>(type + 1); }
inline uint8_t btf_int_encoding(const btf_type *type) { return uint8_t((integerWord(type) >> 24) & 0x0f); }
inline uint8_t btf_int_offset(const btf_type *type) { return uint8_t(integerWord(type) >> 16); }
inline uint8_t btf_int_bits(const btf_type *type) { return uint8_t(integerWord(type)); }
inline uint32_t btf_member_bit_offset(const btf_type *type, uint32_t index)
{
  const uint32_t offset = btf_members(type)[index].offset;
  return (type->info >> 31) ? offset & 0xffffff : offset;
}
inline uint32_t btf_member_bitfield_size(const btf_type *type, uint32_t index)
{
  return (type->info >> 31) ? btf_members(type)[index].offset >> 24 : 0;
}

inline uint32_t btf__type_cnt(const btf *types) { return uint32_t(types->types.size()); }
inline const btf_type *btf__type_by_id(const btf *types, uint32_t id) { return id && id < types->types.size() ? types->types[id] : nullptr; }
inline const char *btf__name_by_offset(const btf *types, uint32_t offset)
{
  return offset < types->strings.size() ? types->strings.c_str() + offset : nullptr;
}

// Follows typedefs, qualifiers and variables. Negative for void or a loop.
inline int btf__resolve_type(const btf *types, uint32_t id)
{
  for (int depth = 0; depth < 32; ++depth)
  {
    const btf_type *type = btf__type_by_id(types, id);
    if (!type) return -1;
    switch (kindOf(type))
    {
      case alias: case volatileKind: case constant: case restrictKind: case typeTag: case variable: id = type->type; break;
      default: return int(id);
    }
  }
  return -1;
}

inline int64_t btf__resolve_size(const btf *types, uint32_t id)
{
  uint64_t elements = 1;
  for (int depth = 0; depth < 32; ++depth)
  {
    const int resolved = btf__resolve_type(types, id);
    const btf_type *type = resolved > 0 ? btf__type_by_id(types, uint32_t(resolved)) : nullptr;
    if (!type) return -1;
    uint64_t size = 0;
    switch (kindOf(type))
    {
      case integer: case structure: case unionKind: case enumeration: case enumeration64: case floating: case dataSection:
        size = type->size;
        break;
      case pointer: size = 8; break;
      case array:
        elements *= btf_array(type)->nelems;
        if (elements > UINT32_MAX) return -1;
        id = btf_array(type)->type;
        continue;
      default: return -1;
    }
    size *= elements;
    return size > UINT32_MAX ? -1 : int64_t(size);
  }
  return -1;
}

inline bool parseTypes(std::string_view section, btf& types)
{
  struct Header { uint16_t magic; uint8_t version, flags; uint32_t headerSize, typeOffset, typeSize, stringOffset, stringSize; } header;
  static_assert(sizeof(Header) == 24);
  if (section.size() < sizeof(header)) return false;
  std::memcpy(&header, section.data(), sizeof(header));
  if (header.magic != 0xeb9f || header.version != 1 || header.headerSize < sizeof(header) || header.headerSize > section.size()) return false;
  const std::string_view body = section.substr(header.headerSize);
  if (header.typeOffset > body.size() || header.typeSize > body.size() - header.typeOffset || header.typeSize % 4 != 0 ||
      header.stringOffset > body.size() || header.stringSize > body.size() - header.stringOffset || header.stringSize == 0 ||
      body[header.stringOffset] != 0 || body[header.stringOffset + header.stringSize - 1] != 0) return false;
  types.strings.assign(body.data() + header.stringOffset, header.stringSize);
  types.words.resize(header.typeSize / 4);
  if (header.typeSize) std::memcpy(types.words.data(), body.data() + header.typeOffset, header.typeSize);
  types.types.assign(1, nullptr);
  for (size_t at = 0; at < types.words.size();)
  {
    if (types.words.size() - at < 3) return false;
    const btf_type *type = reinterpret_cast<const btf_type *>(types.words.data() + at);
    const size_t entries = btf_vlen(type);
    size_t extra = 0;
    switch (kindOf(type))
    {
      case pointer: case forward: case alias: case volatileKind: case constant: case restrictKind: case function:
      case floating: case typeTag: break;
      case integer: case variable: case declarationTag: extra = 1; break;
      case array: extra = 3; break;
      case structure: case unionKind: case dataSection: case enumeration64: extra = entries * 3; break;
      case enumeration: case prototype: extra = entries * 2; break;
      default: return false;
    }
    if (types.words.size() - at - 3 < extra) return false;
    types.types.push_back(type);
    at += 3 + extra;
  }
  return true;
}

// Copies the .BTF section out of an eBPF ELF file.
inline bool findTypeSection(const std::string& file, std::string_view& section)
{
  auto read = [&](uint64_t at, auto& value) {
    if (at > file.size() || sizeof(value) > file.size() - at) return false;
    std::memcpy(&value, file.data() + at, sizeof(value));
    return true;
  };
  struct Section { uint32_t name, type; uint64_t flags, address, offset, size; uint32_t link, info; uint64_t align, entry; };
  static_assert(sizeof(Section) == 64);
  uint16_t machine = 0, entrySize = 0, count = 0, namesIndex = 0;
  uint64_t table = 0;
  if (file.size() < 64 || std::memcmp(file.data(), "\x7f" "ELF\x02\x01\x01", 7) != 0 || !read(18, machine) || machine != 247 ||
      !read(40, table) || !read(58, entrySize) || !read(60, count) || !read(62, namesIndex) || entrySize != sizeof(Section) ||
      namesIndex >= count || table > file.size() || uint64_t(count) * sizeof(Section) > file.size() - table) return false;
  auto contents = [&](uint32_t index, Section& header, std::string_view& bytes) {
    if (!read(table + uint64_t(index) * sizeof(Section), header)) return false;
    if (header.type == 8) { bytes = {}; return true; } // NOBITS
    if (header.offset > file.size() || header.size > file.size() - header.offset) return false;
    bytes = std::string_view(file).substr(header.offset, header.size);
    return true;
  };
  Section header;
  std::string_view names, bytes;
  if (!contents(namesIndex, header, names)) return false;
  bool found = false;
  for (uint32_t index = 1; index < count; ++index)
  {
    if (!contents(index, header, bytes) || header.name >= names.size()) return false;
    const std::string_view name = names.substr(header.name, names.substr(header.name).find('\0'));
    if (name != ".BTF") continue;
    if (found || (header.flags & 0x800)) return false; // duplicate or compressed
    found = true;
    section = bytes;
  }
  return found;
}

struct MapDefinition {
  std::string name;
  uint32_t type = 0, keySize = 0, valueSize = 0, maxEntries = 0, flags = 0, keyType = 0, valueType = 0;
  uint64_t extra = 0;
};

// __uint(name, N) is a pointer to an array of N; __ulong a pointer to an enum.
inline bool declaredNumber(const btf& types, uint32_t member, uint64_t& value)
{
  const int id = btf__resolve_type(&types, member);
  const btf_type *type = id > 0 ? btf__type_by_id(&types, uint32_t(id)) : nullptr;
  if (!type || !btf_is_ptr(type)) return false;
  const int targetID = btf__resolve_type(&types, type->type);
  const btf_type *target = targetID > 0 ? btf__type_by_id(&types, uint32_t(targetID)) : nullptr;
  if (!target) return false;
  if (btf_is_array(target)) value = btf_array(target)->nelems;
  else if (btf_is_enum(target) && btf_vlen(target) == 1) value = uint32_t(btf_enum(target)->val);
  else if (btf_is_enum64(target) && btf_vlen(target) == 1) value = btf_enum64_value(btf_enum64(target));
  else return false;
  return true;
}

inline bool readMaps(const btf& types, std::vector<MapDefinition>& maps, std::string& failure)
{
  const btf_type *section = nullptr;
  for (const btf_type *type : types.types)
  {
    const char *name = type && kindOf(type) == dataSection ? btf__name_by_offset(&types, type->name_off) : nullptr;
    if (name && std::strcmp(name, ".maps") == 0) section = type;
  }
  if (!section) return true; // no maps
  const auto *entries = reinterpret_cast<const btf_section_entry *>(section + 1);
  for (uint32_t index = 0; index < btf_vlen(section); ++index)
  {
    const btf_type *variableType = btf__type_by_id(&types, entries[index].type);
    const char *name = variableType && kindOf(variableType) == variable ? btf__name_by_offset(&types, variableType->name_off) : nullptr;
    const int definitionID = name ? btf__resolve_type(&types, variableType->type) : -1;
    const btf_type *definition = definitionID > 0 ? btf__type_by_id(&types, uint32_t(definitionID)) : nullptr;
    if (!name || !name[0] || !definition || !btf_is_struct(definition))
    {
      failure = "malformed map declaration";
      return false;
    }
    MapDefinition map;
    map.name = name;
    for (uint32_t field = 0; field < btf_vlen(definition); ++field)
    {
      const btf_member& member = btf_members(definition)[field];
      const char *label = btf__name_by_offset(&types, member.name_off);
      const std::string_view key = label ? label : "";
      auto refuse = [&]() { failure = "map " + map.name + ": unsupported declaration field " + std::string(key); return false; };
      if (key == "key" || key == "value")
      {
        const btf_type *type = btf__type_by_id(&types, member.type);
        const int64_t size = type && btf_is_ptr(type) ? btf__resolve_size(&types, type->type) : -1;
        uint32_t& known = key == "key" ? map.keySize : map.valueSize;
        if (size < 0 || (known && known != uint64_t(size))) return refuse();
        known = uint32_t(size);
        (key == "key" ? map.keyType : map.valueType) = type->type;
        continue;
      }
      if (key == "values") // an inner map or program: the value is a descriptor
      {
        if (map.valueSize && map.valueSize != 4) return refuse();
        map.valueSize = 4;
        continue;
      }
      uint64_t number = 0;
      if (!declaredNumber(types, member.type, number)) return refuse();
      if (key == "map_extra") { map.extra = number; continue; }
      if (key == "pinning" || key == "numa_node") continue;
      if (number > UINT32_MAX) return refuse();
      if (key == "type") map.type = uint32_t(number);
      else if (key == "max_entries") map.maxEntries = uint32_t(number);
      else if (key == "map_flags") map.flags = uint32_t(number);
      else if (key == "key_size" && (!map.keySize || map.keySize == number)) map.keySize = uint32_t(number);
      else if (key == "value_size" && (!map.valueSize || map.valueSize == number)) map.valueSize = uint32_t(number);
      else return refuse();
    }
    if (map.type == 0)
    {
      failure = "map " + map.name + ": no type";
      return false;
    }
    maps.push_back(std::move(map));
  }
  return true;
}

inline bool readFile(const char *path, std::string& bytes)
{
  std::unique_ptr<FILE, int (*)(FILE *)> file(std::fopen(path, "rb"), std::fclose);
  if (!file) return false;
  char buffer[65536];
  size_t got = 0;
  while ((got = std::fread(buffer, 1, sizeof(buffer), file.get())) > 0)
  {
    if (bytes.size() + got > (64u << 20)) return false;
    bytes.append(buffer, got);
  }
  return std::ferror(file.get()) == 0;
}

inline bool open(const char *path, btf& types, std::vector<MapDefinition>& maps, std::string& failure)
{
  std::string file;
  std::string_view section;
  if (!readFile(path, file) || !findTypeSection(file, section) || !parseTypes(section, types))
  {
    failure = std::string("cannot open BPF object ") + path;
    return false;
  }
  return readMaps(types, maps, failure);
}

} // namespace ProdigyBPFObjectReader
