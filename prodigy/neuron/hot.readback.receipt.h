#pragma once

#include <string_view>
#include <prodigy/container.retirement.h>

struct HotRetainedStoreReadback {
  String dataSHA256;
  String replaySHA256;
};

static bool parseHotRetainedStoreReadback(String& text, HotRetainedStoreReadback& result)
{
  constexpr std::string_view header = "hotRetainedStoreReadback version=1 dataSHA256=";
  constexpr std::string_view replay = " replaySHA256=";
  constexpr std::string_view stores = " kvStores=";
  std::string_view value(text.c_str(), text.size());
  if (!value.starts_with(header) || !value.ends_with('\n')) return false;
  value.remove_prefix(header.size());
  value.remove_suffix(1);
  if (value.size() < 128 + replay.size() + stores.size() + 1 || value.substr(64, replay.size()) != replay) return false;
  HotRetainedStoreReadback parsed;
  parsed.dataSHA256.assign(value.data(), 64);
  value.remove_prefix(64 + replay.size());
  if (value.substr(64, stores.size()) != stores) return false;
  parsed.replaySHA256.assign(value.data(), 64);
  value.remove_prefix(64 + stores.size());
  if (value.size() > 3 || value[0] == '0' || value.find_first_not_of("0123456789") != std::string_view::npos ||
      (value.size() == 1 && value[0] < '3') || !prodigyIsSHA256HexDigest(parsed.dataSHA256) ||
      !prodigyIsSHA256HexDigest(parsed.replaySHA256)) return false;
  result = std::move(parsed);
  return true;
}
