#pragma once

// A QR code (ISO/IEC 18004 model 2) of raw bytes at error correction level L,
// drawn with half-block characters for a terminal. Mask 0 is always valid; a
// fixed mask keeps this small at the cost of the mask-scoring step.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

class MothershipQR {
public:
  int size = 0;
  std::vector<uint8_t> dark; // size * size, row major

  bool at(int x, int y) const { return x >= 0 && y >= 0 && x < size && y < size && dark[size_t(y * size + x)] != 0; }

  bool encode(std::string_view text)
  {
    // Level L, versions 1-25.
    static constexpr uint8_t eccPerBlock[] = {7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26};
    static constexpr uint8_t blockCount[] = {1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12};
    int version = 0, total = 0, dataBytes = 0;
    for (int candidate = 1; candidate <= int(sizeof(blockCount)); ++candidate)
    {
      total = rawModules(candidate) / 8;
      dataBytes = total - eccPerBlock[candidate - 1] * blockCount[candidate - 1];
      const size_t header = 4 + (candidate < 10 ? 8 : 16);
      if (header + text.size() * 8 <= size_t(dataBytes) * 8) { version = candidate; break; }
    }
    if (version == 0) return false;

    std::vector<bool> bits;
    auto append = [&](uint32_t value, int count) { for (int i = count - 1; i >= 0; --i) bits.push_back((value >> i) & 1); };
    append(4, 4);
    append(uint32_t(text.size()), version < 10 ? 8 : 16);
    for (char byte : text) append(uint8_t(byte), 8);
    for (int i = 0; i < 4 && bits.size() < size_t(dataBytes) * 8; ++i) bits.push_back(false);
    while (bits.size() % 8) bits.push_back(false);
    std::vector<uint8_t> data(bits.size() / 8);
    for (size_t i = 0; i < bits.size(); ++i) data[i / 8] |= uint8_t(bits[i]) << (7 - i % 8);
    for (uint8_t pad = 0xEC; data.size() < size_t(dataBytes); pad ^= 0xEC ^ 0x11) data.push_back(pad);

    // Split into blocks, then interleave data and correction bytes.
    const int blocks = blockCount[version - 1], ecc = eccPerBlock[version - 1];
    const int shortBlocks = blocks - total % blocks, shortData = total / blocks - ecc;
    const std::vector<uint8_t> generator = rsGenerator(ecc);
    std::vector<std::vector<uint8_t>> parts, checks;
    size_t offset = 0;
    for (int block = 0; block < blocks; ++block)
    {
      const size_t length = size_t(shortData + (block >= shortBlocks));
      parts.emplace_back(data.begin() + long(offset), data.begin() + long(offset + length));
      checks.push_back(rsRemainder(parts.back(), generator));
      offset += length;
    }
    std::vector<uint8_t> stream;
    for (size_t i = 0; i <= size_t(shortData); ++i)
      for (const auto& part : parts) if (i < part.size()) stream.push_back(part[i]);
    for (size_t i = 0; i < size_t(ecc); ++i)
      for (const auto& check : checks) stream.push_back(check[i]);

    size = version * 4 + 17;
    dark.assign(size_t(size * size), 0);
    fixed.assign(size_t(size * size), 0);
    drawFunctionPatterns(version);
    size_t bit = 0;
    for (int right = size - 1; right >= 1; right -= 2)
    {
      if (right == 6) right = 5;
      for (int step = 0; step < size; ++step)
        for (int side = 0; side < 2; ++side)
        {
          const int x = right - side;
          const int y = ((right + 1) & 2) == 0 ? size - 1 - step : step;
          if (fixed[size_t(y * size + x)]) continue;
          const bool value = bit < stream.size() * 8 && ((stream[bit / 8] >> (7 - bit % 8)) & 1);
          ++bit;
          dark[size_t(y * size + x)] = value != ((x + y) % 2 == 0);
        }
    }
    return true;
  }

  // Light modules are drawn, so it scans on a dark terminal, and each line
  // sets its own colors, so it also scans on a light one.
  std::string terminalText(void) const
  {
    std::string out;
    for (int y = -4; y < size + 4; y += 2)
    {
      out += "\x1b[97;40m";
      for (int x = -4; x < size + 4; ++x)
      {
        const bool top = !at(x, y), bottom = !at(x, y + 1);
        out += top && bottom ? "\u2588" : top ? "\u2580" : bottom ? "\u2584" : " ";
      }
      out += "\x1b[0m\n";
    }
    return out;
  }

private:
  std::vector<uint8_t> fixed;

  static int rawModules(int version)
  {
    int result = (16 * version + 128) * version + 64;
    if (version >= 2)
    {
      const int align = version / 7 + 2;
      result -= (25 * align - 10) * align - 55;
      if (version >= 7) result -= 36;
    }
    return result;
  }

  static uint8_t multiply(uint8_t a, uint8_t b)
  {
    int product = 0;
    for (int i = 7; i >= 0; --i)
    {
      product = (product << 1) ^ ((product >> 7) * 0x11D);
      product ^= ((b >> i) & 1) * a;
    }
    return uint8_t(product);
  }

  static std::vector<uint8_t> rsGenerator(int degree)
  {
    std::vector<uint8_t> result(static_cast<size_t>(degree), 0);
    result.back() = 1;
    uint8_t root = 1;
    for (int i = 0; i < degree; ++i)
    {
      for (size_t j = 0; j < result.size(); ++j)
      {
        result[j] = multiply(result[j], root);
        if (j + 1 < result.size()) result[j] ^= result[j + 1];
      }
      root = multiply(root, 2);
    }
    return result;
  }

  static std::vector<uint8_t> rsRemainder(const std::vector<uint8_t>& data, const std::vector<uint8_t>& generator)
  {
    std::vector<uint8_t> result(generator.size(), 0);
    for (uint8_t byte : data)
    {
      const uint8_t factor = byte ^ result.front();
      result.erase(result.begin());
      result.push_back(0);
      for (size_t i = 0; i < result.size(); ++i) result[i] ^= multiply(generator[i], factor);
    }
    return result;
  }

  void set(int x, int y, bool value)
  {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    dark[size_t(y * size + x)] = value;
    fixed[size_t(y * size + x)] = 1;
  }

  void drawFunctionPatterns(int version)
  {
    for (int i = 0; i < size; ++i) { set(6, i, i % 2 == 0); set(i, 6, i % 2 == 0); }
    for (auto [cx, cy] : {std::array {3, 3}, std::array {size - 4, 3}, std::array {3, size - 4}})
      for (int dy = -4; dy <= 4; ++dy)
        for (int dx = -4; dx <= 4; ++dx)
        {
          const int ring = std::max(std::abs(dx), std::abs(dy));
          set(cx + dx, cy + dy, ring != 2 && ring != 4);
        }
    if (version >= 2)
    {
      const int count = version / 7 + 2;
      const int step = (version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
      std::vector<int> centers {6};
      for (int i = 0; i < count - 1; ++i) centers.insert(centers.begin() + 1, size - 7 - i * step);
      for (int i = 0; i < count; ++i)
        for (int j = 0; j < count; ++j)
        {
          if ((i == 0 && j == 0) || (i == 0 && j == count - 1) || (i == count - 1 && j == 0)) continue;
          for (int dy = -2; dy <= 2; ++dy)
            for (int dx = -2; dx <= 2; ++dx) set(centers[size_t(i)] + dx, centers[size_t(j)] + dy, std::max(std::abs(dx), std::abs(dy)) != 1);
        }
    }
    // Format: level L (01), mask 0.
    int remainder = 1 << 3;
    for (int i = 0; i < 10; ++i) remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
    const int format = (((1 << 3) << 10) | remainder) ^ 0x5412;
    auto bit = [](int value, int index) { return ((value >> index) & 1) != 0; };
    for (int i = 0; i <= 5; ++i) set(8, i, bit(format, i));
    set(8, 7, bit(format, 6));
    set(8, 8, bit(format, 7));
    set(7, 8, bit(format, 8));
    for (int i = 9; i < 15; ++i) set(14 - i, 8, bit(format, i));
    for (int i = 0; i < 8; ++i) set(size - 1 - i, 8, bit(format, i));
    for (int i = 8; i < 15; ++i) set(8, size - 15 + i, bit(format, i));
    set(8, size - 8, true);
    if (version >= 7)
    {
      int check = version;
      for (int i = 0; i < 12; ++i) check = (check << 1) ^ ((check >> 11) * 0x1F25);
      const int value = (version << 12) | check;
      for (int i = 0; i < 18; ++i)
      {
        set(size - 11 + i % 3, i / 3, bit(value, i));
        set(i / 3, size - 11 + i % 3, bit(value, i));
      }
    }
  }
};
