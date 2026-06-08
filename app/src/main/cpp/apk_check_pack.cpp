#include <jni.h>
#include <android/log.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <fcntl.h>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr const char *kLogTag = "ApkCheckPack";

using Clock = std::chrono::steady_clock;

int64_t elapsedMs(Clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
}

struct JsonValue {
  using Array = std::vector<JsonValue>;
  using Object = std::map<std::string, JsonValue>;

  std::variant<std::nullptr_t, std::string, Array, Object> value;

  const std::string *asString() const {
    return std::get_if<std::string>(&value);
  }

  const Array *asArray() const {
    return std::get_if<Array>(&value);
  }

  const Object *asObject() const {
    return std::get_if<Object>(&value);
  }
};

class JsonParser {
 public:
  explicit JsonParser(std::string text) : text_(std::move(text)) {}

  JsonValue parse() {
    skipWhitespace();
    return parseValue();
  }

 private:
  JsonValue parseValue() {
    skipWhitespace();
    if (pos_ >= text_.size()) return {};
    const char c = text_[pos_];
    if (c == '"') return JsonValue{parseString()};
    if (c == '[') return JsonValue{parseArray()};
    if (c == '{') return JsonValue{parseObject()};
    while (pos_ < text_.size() && std::string(",]} \r\n\t").find(text_[pos_]) == std::string::npos) {
      pos_++;
    }
    return {};
  }

  std::string parseString() {
    std::string out;
    if (text_[pos_] != '"') return out;
    pos_++;
    while (pos_ < text_.size()) {
      const char c = text_[pos_++];
      if (c == '"') break;
      if (c != '\\' || pos_ >= text_.size()) {
        out.push_back(c);
        continue;
      }
      const char escaped = text_[pos_++];
      switch (escaped) {
        case '"':
        case '\\':
        case '/':
          out.push_back(escaped);
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u':
          out.append("\\u");
          for (int i = 0; i < 4 && pos_ < text_.size(); i++) out.push_back(text_[pos_++]);
          break;
        default:
          out.push_back(escaped);
      }
    }
    return out;
  }

  JsonValue::Array parseArray() {
    JsonValue::Array array;
    pos_++;
    while (pos_ < text_.size()) {
      skipWhitespace();
      if (pos_ < text_.size() && text_[pos_] == ']') {
        pos_++;
        break;
      }
      array.push_back(parseValue());
      skipWhitespace();
      if (pos_ < text_.size() && text_[pos_] == ',') pos_++;
    }
    return array;
  }

  JsonValue::Object parseObject() {
    JsonValue::Object object;
    pos_++;
    while (pos_ < text_.size()) {
      skipWhitespace();
      if (pos_ < text_.size() && text_[pos_] == '}') {
        pos_++;
        break;
      }
      std::string key = parseString();
      skipWhitespace();
      if (pos_ < text_.size() && text_[pos_] == ':') pos_++;
      object.emplace(std::move(key), parseValue());
      skipWhitespace();
      if (pos_ < text_.size() && text_[pos_] == ',') pos_++;
    }
    return object;
  }

  void skipWhitespace() {
    while (pos_ < text_.size() && std::string(" \r\n\t").find(text_[pos_]) != std::string::npos) {
      pos_++;
    }
  }

  std::string text_;
  size_t pos_ = 0;
};

std::string getStringField(const JsonValue::Object &object, const std::string &name) {
  const auto it = object.find(name);
  if (it == object.end()) return {};
  const auto value = it->second.asString();
  return value ? *value : std::string();
}

std::vector<std::string> getStringArray(const JsonValue::Object &object, const std::string &name) {
  std::vector<std::string> out;
  const auto it = object.find(name);
  if (it == object.end()) return out;
  const auto array = it->second.asArray();
  if (!array) return out;
  out.reserve(array->size());
  for (const auto &item : *array) {
    const auto value = item.asString();
    if (value && !value->empty()) out.push_back(*value);
  }
  return out;
}

struct SdkRule {
  std::string soname;
  std::string label;
  std::string team;
};

struct SdkRules {
  std::vector<SdkRule> rules;
  std::unordered_map<std::string, std::vector<SdkRule>> bySoname;
};

struct Match {
  std::string category;
  std::string name;
  std::string matchType;
  std::string path;
  std::string detail;
};

enum class RegexNameKind {
  Any,
  So,
  Apk
};

struct SoregexRule {
  std::string pattern;
  std::regex expression;
  RegexNameKind nameKind;
};

struct PackRule {
  std::string vendor;
  std::vector<std::string> sopath;
  std::vector<std::string> soname;
  std::vector<std::string> other;
  std::vector<SoregexRule> soregex;
  std::vector<std::string> jclass;
};

struct ParsedRules {
  std::vector<PackRule> packRules;
  SdkRules sdkRules;
};

RegexNameKind inferRegexNameKind(const std::string &pattern) {
  if (pattern.find("\\.so") != std::string::npos || pattern.find(".so") != std::string::npos) return RegexNameKind::So;
  if (pattern.find("\\.apk") != std::string::npos || pattern.find(".apk") != std::string::npos) return RegexNameKind::Apk;
  return RegexNameKind::Any;
}

std::vector<PackRule> parsePackRules(const std::string &json) {
  std::vector<PackRule> rules;
  const JsonValue root = JsonParser(json).parse();
  const auto object = root.asObject();
  if (!object) return rules;
  rules.reserve(object->size());
  for (const auto &[vendor, value] : *object) {
    const auto ruleObject = value.asObject();
    if (!ruleObject) continue;
    std::vector<SoregexRule> soregex;
    for (const auto &pattern : getStringArray(*ruleObject, "soregex")) {
      try {
        soregex.push_back(SoregexRule{
          pattern,
          std::regex(pattern, std::regex::ECMAScript | std::regex::optimize),
          inferRegexNameKind(pattern)
        });
      } catch (const std::regex_error &) {
      }
    }
    rules.push_back(PackRule{
      vendor,
      getStringArray(*ruleObject, "sopath"),
      getStringArray(*ruleObject, "soname"),
      getStringArray(*ruleObject, "other"),
      std::move(soregex),
      getStringArray(*ruleObject, "jclass")
    });
  }
  return rules;
}

SdkRules parseSdkRules(const std::string &json) {
  SdkRules rules;
  const JsonValue root = JsonParser(json).parse();
  const auto array = root.asArray();
  if (!array) return rules;
  rules.rules.reserve(array->size());
  for (const auto &item : *array) {
    const auto object = item.asObject();
    if (!object) continue;
    std::string label;
    std::string team;
    if (const auto zh = object->find("zh"); zh != object->end()) {
      if (const auto zhObject = zh->second.asObject()) {
        label = getStringField(*zhObject, "label");
        team = getStringField(*zhObject, "dev_team");
      }
    }
    if ((label.empty() || team.empty())) {
      if (const auto en = object->find("en"); en != object->end()) {
        if (const auto enObject = en->second.asObject()) {
          if (label.empty()) label = getStringField(*enObject, "label");
          if (team.empty()) team = getStringField(*enObject, "dev_team");
        }
      }
    }
    const std::string soname = getStringField(*object, "soname");
    if (!soname.empty()) {
      SdkRule rule{soname, label, team};
      rules.bySoname[soname].push_back(rule);
      rules.rules.push_back(std::move(rule));
    }
  }
  return rules;
}

std::shared_ptr<const ParsedRules> getParsedRules(const std::string &packJson, const std::string &sdkJson) {
  static std::mutex mutex;
  static std::string cachedPackJson;
  static std::string cachedSdkJson;
  static std::shared_ptr<const ParsedRules> cachedRules;

  std::lock_guard<std::mutex> lock(mutex);
  if (cachedRules && cachedPackJson == packJson && cachedSdkJson == sdkJson) {
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "native rules cache hit");
    return cachedRules;
  }

  const auto start = Clock::now();
  auto rules = std::make_shared<ParsedRules>(ParsedRules{
    parsePackRules(packJson),
    parseSdkRules(sdkJson)
  });
  __android_log_print(
    ANDROID_LOG_INFO,
    kLogTag,
    "native rules parsed: pack=%zu sdk=%zu elapsed=%lldms",
    rules->packRules.size(),
    rules->sdkRules.rules.size(),
    static_cast<long long>(elapsedMs(start))
  );
  cachedPackJson = packJson;
  cachedSdkJson = sdkJson;
  cachedRules = rules;
  return rules;
}

class Source {
 public:
  virtual ~Source() = default;
  virtual uint64_t size() const = 0;
  virtual bool read(uint64_t offset, uint64_t length, std::vector<uint8_t> &out) const = 0;
};

class FileSource : public Source {
 public:
  explicit FileSource(std::string path) : path_(std::move(path)) {
    fd_ = open(path_.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_ < 0) return;
    struct stat statBuf {};
    if (fstat(fd_, &statBuf) != 0 || statBuf.st_size < 0) {
      close(fd_);
      fd_ = -1;
      return;
    }
    size_ = static_cast<uint64_t>(statBuf.st_size);
  }

  ~FileSource() override {
    if (fd_ >= 0) close(fd_);
  }

  uint64_t size() const override {
    return size_;
  }

  bool read(uint64_t offset, uint64_t length, std::vector<uint8_t> &out) const override {
    if (fd_ < 0 || offset > size_ || length > size_ - offset) return false;
    out.resize(static_cast<size_t>(length));
    size_t readBytes = 0;
    while (readBytes < out.size()) {
      const ssize_t result = pread(
        fd_,
        out.data() + readBytes,
        out.size() - readBytes,
        static_cast<off_t>(offset + readBytes)
      );
      if (result <= 0) return false;
      readBytes += static_cast<size_t>(result);
    }
    return true;
  }

 private:
  std::string path_;
  int fd_ = -1;
  uint64_t size_ = 0;
};

class MemorySource : public Source {
 public:
  explicit MemorySource(const std::vector<uint8_t> &data) : data_(data) {}

  uint64_t size() const override {
    return data_.size();
  }

  bool read(uint64_t offset, uint64_t length, std::vector<uint8_t> &out) const override {
    if (offset > data_.size() || length > data_.size() - offset) return false;
    out.assign(data_.begin() + static_cast<std::ptrdiff_t>(offset),
               data_.begin() + static_cast<std::ptrdiff_t>(offset + length));
    return true;
  }

 private:
  const std::vector<uint8_t> &data_;
};

uint16_t read16(const std::vector<uint8_t> &data, size_t offset) {
  return static_cast<uint16_t>(data[offset] | (data[offset + 1] << 8));
}

uint32_t read32(const std::vector<uint8_t> &data, size_t offset) {
  return static_cast<uint32_t>(data[offset] |
                               (data[offset + 1] << 8) |
                               (data[offset + 2] << 16) |
                               (data[offset + 3] << 24));
}

struct ZipEntry {
  std::string name;
  uint16_t method = 0;
  uint64_t compressedSize = 0;
  uint64_t uncompressedSize = 0;
  uint64_t localHeaderOffset = 0;
};

std::vector<ZipEntry> parseCentralDirectory(const Source &source) {
  constexpr uint32_t eocdSignature = 0x06054b50;
  constexpr uint32_t centralSignature = 0x02014b50;
  const uint64_t totalSize = source.size();
  if (totalSize < 22) return {};

  const uint64_t tailSize = std::min<uint64_t>(totalSize, 65557);
  std::vector<uint8_t> tail;
  if (!source.read(totalSize - tailSize, tailSize, tail)) return {};

  int64_t eocd = -1;
  for (int64_t i = static_cast<int64_t>(tail.size()) - 22; i >= 0; i--) {
    if (read32(tail, static_cast<size_t>(i)) == eocdSignature) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return {};

  const uint16_t count = read16(tail, static_cast<size_t>(eocd) + 10);
  const uint32_t centralSize = read32(tail, static_cast<size_t>(eocd) + 12);
  const uint32_t centralOffset = read32(tail, static_cast<size_t>(eocd) + 16);
  std::vector<uint8_t> central;
  if (!source.read(centralOffset, centralSize, central)) return {};

  std::vector<ZipEntry> entries;
  entries.reserve(count);
  size_t pos = 0;
  while (pos + 46 <= central.size() && read32(central, pos) == centralSignature) {
    const uint16_t method = read16(central, pos + 10);
    const uint32_t compressedSize = read32(central, pos + 20);
    const uint32_t uncompressedSize = read32(central, pos + 24);
    const uint16_t nameLen = read16(central, pos + 28);
    const uint16_t extraLen = read16(central, pos + 30);
    const uint16_t commentLen = read16(central, pos + 32);
    const uint32_t localOffset = read32(central, pos + 42);
    if (pos + 46 + nameLen + extraLen + commentLen > central.size()) break;
    std::string name(reinterpret_cast<const char *>(central.data() + pos + 46), nameLen);
    entries.push_back(ZipEntry{name, method, compressedSize, uncompressedSize, localOffset});
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

bool inflateRaw(const std::vector<uint8_t> &compressed, uint64_t expectedSize, uint64_t maxBytes, std::vector<uint8_t> &out) {
  z_stream stream{};
  if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) return false;
  out.clear();
  out.reserve(static_cast<size_t>(std::min(expectedSize, maxBytes)));
  std::vector<uint8_t> buffer(64 * 1024);
  stream.next_in = const_cast<Bytef *>(compressed.data());
  stream.avail_in = static_cast<uInt>(compressed.size());
  bool ok = true;
  while (ok) {
    stream.next_out = buffer.data();
    stream.avail_out = static_cast<uInt>(buffer.size());
    const int result = inflate(&stream, Z_NO_FLUSH);
    if (result != Z_OK && result != Z_STREAM_END) {
      ok = false;
      break;
    }
    const size_t produced = buffer.size() - stream.avail_out;
    const size_t allowed = static_cast<size_t>(std::min<uint64_t>(produced, maxBytes - out.size()));
    out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(allowed));
    if (out.size() >= maxBytes || result == Z_STREAM_END) break;
  }
  inflateEnd(&stream);
  return ok;
}

bool readEntryData(const Source &source, const ZipEntry &entry, uint64_t maxBytes, std::vector<uint8_t> &out) {
  constexpr uint32_t localSignature = 0x04034b50;
  if (entry.uncompressedSize > maxBytes || entry.compressedSize > maxBytes) return false;
  std::vector<uint8_t> header;
  if (!source.read(entry.localHeaderOffset, 30, header) || read32(header, 0) != localSignature) return false;
  const uint16_t nameLen = read16(header, 26);
  const uint16_t extraLen = read16(header, 28);
  const uint64_t dataOffset = entry.localHeaderOffset + 30 + nameLen + extraLen;
  std::vector<uint8_t> compressed;
  if (!source.read(dataOffset, entry.compressedSize, compressed)) return false;
  if (entry.method == 0) {
    out = std::move(compressed);
    return out.size() <= maxBytes;
  }
  if (entry.method == 8) {
    return inflateRaw(compressed, entry.uncompressedSize, maxBytes, out);
  }
  return false;
}

bool contains(const std::string &text, const std::string &pattern) {
  return !pattern.empty() && text.find(pattern) != std::string::npos;
}

class BytePatternMatcher {
 public:
  void add(const std::string &pattern) {
    if (pattern.empty()) return;
    int node = 0;
    for (const unsigned char c : pattern) {
      int &next = nodes_[node].next[c];
      if (next < 0) {
        next = static_cast<int>(nodes_.size());
        nodes_.emplace_back();
      }
      node = next;
    }
    nodes_[node].outputs.push_back(patternCount_++);
  }

  void build() {
    std::queue<int> queue;
    for (int c = 0; c < 256; c++) {
      int &next = nodes_[0].next[c];
      if (next < 0) {
        next = 0;
      } else {
        nodes_[next].fail = 0;
        queue.push(next);
      }
    }

    while (!queue.empty()) {
      const int current = queue.front();
      queue.pop();
      const int fail = nodes_[current].fail;
      nodes_[current].outputs.insert(
        nodes_[current].outputs.end(),
        nodes_[fail].outputs.begin(),
        nodes_[fail].outputs.end()
      );
      for (int c = 0; c < 256; c++) {
        int &next = nodes_[current].next[c];
        if (next < 0) {
          next = nodes_[fail].next[c];
        } else {
          nodes_[next].fail = nodes_[fail].next[c];
          queue.push(next);
        }
      }
    }
  }

  std::vector<bool> find(const std::vector<uint8_t> &data) const {
    std::vector<bool> matched(patternCount_, false);
    int node = 0;
    size_t remaining = patternCount_;
    for (const unsigned char c : data) {
      node = nodes_[node].next[c];
      for (const int index : nodes_[node].outputs) {
        if (!matched[index]) {
          matched[index] = true;
          if (--remaining == 0) return matched;
        }
      }
    }
    return matched;
  }

  std::vector<int> findIndexes(const std::vector<uint8_t> &data) const {
    std::vector<uint8_t> matched(patternCount_, 0);
    std::vector<int> indexes;
    int node = 0;
    size_t remaining = patternCount_;
    for (const unsigned char c : data) {
      node = nodes_[node].next[c];
      for (const int index : nodes_[node].outputs) {
        if (!matched[index]) {
          matched[index] = 1;
          indexes.push_back(index);
          if (--remaining == 0) return indexes;
        }
      }
    }
    return indexes;
  }

  std::vector<bool> find(const std::string &text) const {
    std::vector<bool> matched(patternCount_, false);
    int node = 0;
    size_t remaining = patternCount_;
    for (const unsigned char c : text) {
      node = nodes_[node].next[c];
      for (const int index : nodes_[node].outputs) {
        if (!matched[index]) {
          matched[index] = true;
          if (--remaining == 0) return matched;
        }
      }
    }
    return matched;
  }

 private:
  struct Node {
    Node() {
      next.fill(-1);
    }

    std::array<int, 256> next;
    int fail = 0;
    std::vector<int> outputs;
  };

  std::vector<Node> nodes_ = {Node()};
  size_t patternCount_ = 0;
};

std::string baseName(const std::string &path) {
  const auto pos = path.find_last_of('/');
  return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::string lower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return value;
}

bool endsWithIgnoreCase(const std::string &value, const std::string &suffix) {
  if (value.size() < suffix.size()) return false;
  return lower(value.substr(value.size() - suffix.size())) == lower(suffix);
}

bool matchesRegexNameKind(const std::string &name, RegexNameKind kind) {
  switch (kind) {
    case RegexNameKind::So:
      return endsWithIgnoreCase(name, ".so");
    case RegexNameKind::Apk:
      return endsWithIgnoreCase(name, ".apk");
    case RegexNameKind::Any:
      return true;
  }
}

std::string truncate(std::string value, size_t maxLength = 160) {
  if (value.size() <= maxLength) return value;
  value.resize(maxLength);
  value.append("...");
  return value;
}

std::vector<std::pair<std::string, std::string>> antiPatterns() {
  return {
    {"ROOT", "/data/adb/magisk"}, {"ROOT", "/data/adb/ksu"}, {"ROOT", "/system/bin/su"},
    {"ROOT", "/system/xbin/su"}, {"ROOT", "com.topjohnwu.magisk"}, {"ROOT", "eu.chainfire.supersu"},
    {"ROOT", "de.robv.android.xposed.installer"}, {"ROOT", "me.weishu.kernelsu"},
    {"EMU", "goldfish"}, {"EMU", "ro.kernel.qemu"}, {"EMU", "/dev/qemu_pipe"},
    {"EMU", "generic_x86"}, {"EMU", "Build.HARDWARE=goldfish"}, {"EMU", "10.0.2.15"},
    {"DEBUG", "frida-gadget"}, {"DEBUG", "frida-server"}, {"DEBUG", "gdbserver"},
    {"DEBUG", "android_server"}, {"DEBUG", "Landroid/os/Debug;->isDebuggerConnected()Z"},
    {"DEBUG", "de.robv.android.xposed.XposedBridge"}, {"DEBUG", "ptrace"},
    {"PROXY", "Lokhttp3/Proxy;->NO_PROXY:Lokhttp3/Proxy;"},
    {"PROXY", "Ljava/lang/System;->getProperty(Ljava/lang/String;)Ljava/lang/String;"},
    {"PROXY", "Landroid/net/Proxy;->getDefaultProxy()Landroid/net/Proxy;"},
    {"PROXY", "NetworkCapabilities.TRANSPORT_VPN"}, {"PROXY", "VPNService"}
  };
}

struct HardcodedRule {
  std::string category;
  std::string pattern;
};

struct DexPattern {
  std::string pattern;
  std::string category;
  std::string name;
  std::string matchType;
  std::string detail;
};

struct ExactPathPattern {
  std::string vendor;
};

struct PathPattern {
  std::string pattern;
  std::string vendor;
  std::string matchType;
};

struct CompiledMatchers {
  std::unordered_map<std::string, std::vector<ExactPathPattern>> exactPathPatterns;
  std::vector<PathPattern> pathPatterns;
  BytePatternMatcher pathMatcher;
  std::vector<DexPattern> dexPatterns;
  BytePatternMatcher dexMatcher;
};

std::shared_ptr<const CompiledMatchers> getCompiledMatchers(const std::vector<PackRule> &packRules) {
  static std::mutex mutex;
  static const std::vector<PackRule> *cachedPackRules = nullptr;
  static std::shared_ptr<const CompiledMatchers> cachedMatchers;

  std::lock_guard<std::mutex> lock(mutex);
  if (cachedMatchers && cachedPackRules == &packRules) {
    return cachedMatchers;
  }

  const auto start = Clock::now();
  auto matchers = std::make_shared<CompiledMatchers>();
  for (const auto &rule : packRules) {
    for (const auto &pattern : rule.sopath) {
      matchers->exactPathPatterns[pattern].push_back(ExactPathPattern{rule.vendor});
    }
    for (const auto &pattern : rule.soname) {
      matchers->pathPatterns.push_back(PathPattern{pattern, rule.vendor, "soname"});
      matchers->pathMatcher.add(pattern);
    }
    for (const auto &pattern : rule.other) {
      matchers->pathPatterns.push_back(PathPattern{pattern, rule.vendor, "other"});
      matchers->pathMatcher.add(pattern);
    }
    for (const auto &pattern : rule.jclass) {
      if (!pattern.empty() && pattern.rfind("//", 0) != 0) {
        matchers->dexPatterns.push_back(DexPattern{pattern, "PACK", rule.vendor, "jclass", pattern});
        matchers->dexMatcher.add(pattern);
      }
    }
  }
  for (const auto &[category, pattern] : antiPatterns()) {
    matchers->dexPatterns.push_back(DexPattern{pattern, category, pattern, "dex", {}});
    matchers->dexMatcher.add(pattern);
  }
  matchers->pathMatcher.build();
  matchers->dexMatcher.build();

  __android_log_print(
    ANDROID_LOG_INFO,
    kLogTag,
    "native matchers built: exactPathPatterns=%zu pathPatterns=%zu dexPatterns=%zu elapsed=%lldms",
    matchers->exactPathPatterns.size(),
    matchers->pathPatterns.size(),
    matchers->dexPatterns.size(),
    static_cast<long long>(elapsedMs(start))
  );
  cachedPackRules = &packRules;
  cachedMatchers = matchers;
  return matchers;
}

std::vector<HardcodedRule> hardcodedRules() {
  return {
    {"SENSITIVE", "(?i)password\\s*=\\s*['\"][^'\"]{3,}['\"]"},
    {"SENSITIVE", "(?i)secret\\s*=\\s*['\"][^'\"]{3,}['\"]"},
    {"SENSITIVE", "(?i)api[_-]?key\\s*=\\s*['\"][^'\"]{3,}['\"]"},
    {"PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----"},
    {"PRIVATE_KEY", "-----BEGIN EC PRIVATE KEY-----"},
    {"API_KEY", "[aA][pP][iI]_?[kK][eE][yY].{0,20}['\"][0-9a-zA-Z]{32,45}['\"]"},
    {"API_KEY", "AIza[0-9A-Za-z\\-_]{35}"},
    {"TOKEN", "access_token=[0-9a-zA-Z]+"},
    {"TOKEN", "eyJhbGciOiJ"},
    {"CLOUD", "((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})"},
    {"SERVICE_ACCOUNT", "\"service_account\""},
    {"PAYMENT", "sk_live_[0-9a-zA-Z]{24}"},
    {"PAYMENT", "sq0csp-[0-9A-Za-z\\-_]{43}"},
    {"PLATFORM", "https://hooks\\.slack\\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}"}
  };
}

void addMatch(std::vector<Match> &matches, std::set<std::string> &seen, Match match) {
  const std::string key = match.category + '\n' + match.name + '\n' + match.matchType + '\n' + match.path + '\n' + match.detail;
  if (seen.insert(key).second) matches.push_back(std::move(match));
}

void scanSource(const Source &source,
                const std::string &sourceName,
                const std::vector<PackRule> &packRules,
                const SdkRules &sdkRules,
                const CompiledMatchers &matchers,
                uint64_t maxEntryBytes,
                bool scanHardcoded,
                int depth,
                std::vector<Match> &matches,
                std::set<std::string> &seen) {
  const auto totalStart = Clock::now();
  const auto zipStart = Clock::now();
  const auto entries = parseCentralDirectory(source);
  const auto zipMs = elapsedMs(zipStart);
  if (entries.empty()) {
    __android_log_print(
      ANDROID_LOG_INFO,
      kLogTag,
      "native scan source skipped: source=%s depth=%d size=%llu zipMs=%lld reason=no_entries",
      sourceName.c_str(),
      depth,
      static_cast<unsigned long long>(source.size()),
      static_cast<long long>(zipMs)
    );
    return;
  }

  const auto nameStart = Clock::now();
  std::vector<std::string> names;
  names.reserve(entries.size());
  for (const auto &entry : entries) names.push_back(entry.name);

  const auto matchesBeforeNameRules = matches.size();
  const auto exactNameStart = Clock::now();
  for (const auto &name : names) {
    const auto exactIt = matchers.exactPathPatterns.find(name);
    if (exactIt != matchers.exactPathPatterns.end()) {
      for (const auto &pattern : exactIt->second) {
        addMatch(matches, seen, {"PACK", pattern.vendor, "sopath", name, {}});
      }
    }
  }
  const auto exactNameMs = elapsedMs(exactNameStart);

  const auto regexNameStart = Clock::now();
  for (const auto &rule : packRules) {
    for (const auto &soregex : rule.soregex) {
      for (const auto &name : names) {
        if (matchesRegexNameKind(name, soregex.nameKind) && std::regex_search(name, soregex.expression)) {
          addMatch(matches, seen, {"PACK", rule.vendor, "soregex", name, soregex.pattern});
        }
      }
    }
  }
  const auto regexNameMs = elapsedMs(regexNameStart);

  const auto pathNameStart = Clock::now();
  for (const auto &name : names) {
    const auto matched = matchers.pathMatcher.find(name);
    for (size_t i = 0; i < matched.size(); i++) {
      if (matched[i]) {
        const auto &pattern = matchers.pathPatterns[i];
        addMatch(matches, seen, {"PACK", pattern.vendor, pattern.matchType, name, pattern.pattern});
      }
    }
  }
  const auto pathNameMs = elapsedMs(pathNameStart);
  const auto nameRulesMs = elapsedMs(nameStart);
  const size_t nameRuleMatches = matches.size() - matchesBeforeNameRules;

  const auto sdkStart = Clock::now();
  size_t soCount = 0;
  size_t certCount = 0;
  const auto matchesBeforeSdk = matches.size();
  for (const auto &entry : entries) {
    if (endsWithIgnoreCase(entry.name, ".so")) {
      soCount++;
      const auto it = sdkRules.bySoname.find(baseName(entry.name));
      if (it != sdkRules.bySoname.end()) {
        for (const auto &sdk : it->second) {
          addMatch(matches, seen, {"SDK", sdk.label, sdk.team, entry.name, sdk.soname});
        }
      }
    }
    if (endsWithIgnoreCase(entry.name, ".crt") || endsWithIgnoreCase(entry.name, ".cer") ||
        endsWithIgnoreCase(entry.name, ".pem") || endsWithIgnoreCase(entry.name, ".der") ||
        endsWithIgnoreCase(entry.name, ".p12") || endsWithIgnoreCase(entry.name, ".pfx") ||
        endsWithIgnoreCase(entry.name, ".rsa") || endsWithIgnoreCase(entry.name, ".dsa")) {
      certCount++;
      addMatch(matches, seen, {"CERT", "Certificate file", "file", entry.name, {}});
    }
  }
  const auto sdkMs = elapsedMs(sdkStart);
  const size_t sdkCertMatches = matches.size() - matchesBeforeSdk;

  const auto dexReadStart = Clock::now();
  std::vector<std::pair<std::string, std::vector<uint8_t>>> dexFiles;
  uint64_t dexBytes = 0;
  for (const auto &entry : entries) {
    if (!endsWithIgnoreCase(entry.name, ".dex")) continue;
    std::vector<uint8_t> data;
    if (readEntryData(source, entry, maxEntryBytes, data)) {
      dexBytes += data.size();
      dexFiles.emplace_back(entry.name, std::move(data));
    }
  }
  const auto dexReadMs = elapsedMs(dexReadStart);

  const auto dexScanStart = Clock::now();
  const auto matchesBeforeDex = matches.size();
  std::vector<std::future<std::vector<Match>>> dexScanTasks;
  dexScanTasks.reserve(dexFiles.size());
  for (size_t dexIndex = 0; dexIndex < dexFiles.size(); dexIndex++) {
    dexScanTasks.push_back(std::async(std::launch::async, [&matchers, &dexFiles, dexIndex]() {
      std::vector<Match> localMatches;
      const auto &[dexName, dexData] = dexFiles[dexIndex];
      for (const int index : matchers.dexMatcher.findIndexes(dexData)) {
        const auto &pattern = matchers.dexPatterns[static_cast<size_t>(index)];
        localMatches.push_back({pattern.category, pattern.name, pattern.matchType, dexName, pattern.detail});
      }
      return localMatches;
    }));
  }
  for (auto &task : dexScanTasks) {
    for (auto &match : task.get()) {
      addMatch(matches, seen, std::move(match));
    }
  }
  const auto dexScanMs = elapsedMs(dexScanStart);
  const size_t dexMatches = matches.size() - matchesBeforeDex;

  int64_t hardcodeMs = 0;
  if (scanHardcoded) {
    const auto hardcodeStart = Clock::now();
    const auto rules = hardcodedRules();
    for (const auto &entry : entries) {
      if (entry.name.empty() || entry.name.back() == '/') continue;
      std::vector<uint8_t> data;
      if (!readEntryData(source, entry, maxEntryBytes, data)) continue;
      const std::string text(reinterpret_cast<const char *>(data.data()), data.size());
      for (const auto &rule : rules) {
        std::string pattern = rule.pattern;
        std::regex::flag_type flags = std::regex::ECMAScript;
        if (pattern.rfind("(?i)", 0) == 0) {
          flags |= std::regex::icase;
          pattern.erase(0, 4);
        }
        try {
          std::smatch match;
          if (std::regex_search(text, match, std::regex(pattern, flags))) {
            addMatch(matches, seen, {"HARDCODE", rule.category, "regex", entry.name, truncate(match.str())});
          }
        } catch (const std::regex_error &) {
        }
      }
    }
    hardcodeMs = elapsedMs(hardcodeStart);
  }

  int64_t nestedMs = 0;
  size_t nestedCount = 0;
  if (depth == 0) {
    const auto nestedStart = Clock::now();
    for (const auto &entry : entries) {
      if (!endsWithIgnoreCase(entry.name, ".apk")) continue;
      std::vector<uint8_t> nestedApk;
      if (!readEntryData(source, entry, maxEntryBytes, nestedApk)) continue;
      nestedCount++;
      addMatch(matches, seen, {"EMBEDDED_APK", "Embedded APK", "file", entry.name, {}});
      const MemorySource nestedSource(nestedApk);
      scanSource(nestedSource, entry.name, packRules, sdkRules, matchers, maxEntryBytes, scanHardcoded, depth + 1, matches, seen);
    }
    nestedMs = elapsedMs(nestedStart);
  }

  __android_log_print(
    ANDROID_LOG_INFO,
    kLogTag,
    "native scan source complete: source=%s depth=%d size=%llu entries=%zu so=%zu cert=%zu dex=%zu dexBytes=%llu nested=%zu matches=%zu nameMatches=%zu sdkCertMatches=%zu dexMatches=%zu zipMs=%lld nameMs=%lld exactNameMs=%lld regexNameMs=%lld pathNameMs=%lld sdkMs=%lld dexReadMs=%lld dexScanMs=%lld hardcodeMs=%lld nestedMs=%lld totalMs=%lld",
    sourceName.c_str(),
    depth,
    static_cast<unsigned long long>(source.size()),
    entries.size(),
    soCount,
    certCount,
    dexFiles.size(),
    static_cast<unsigned long long>(dexBytes),
    nestedCount,
    matches.size(),
    nameRuleMatches,
    sdkCertMatches,
    dexMatches,
    static_cast<long long>(zipMs),
    static_cast<long long>(nameRulesMs),
    static_cast<long long>(exactNameMs),
    static_cast<long long>(regexNameMs),
    static_cast<long long>(pathNameMs),
    static_cast<long long>(sdkMs),
    static_cast<long long>(dexReadMs),
    static_cast<long long>(dexScanMs),
    static_cast<long long>(hardcodeMs),
    static_cast<long long>(nestedMs),
    static_cast<long long>(elapsedMs(totalStart))
  );
}

std::string escapeJson(const std::string &value) {
  std::ostringstream out;
  for (const unsigned char c : value) {
    switch (c) {
      case '"':
        out << "\\\"";
        break;
      case '\\':
        out << "\\\\";
        break;
      case '\n':
        out << "\\n";
        break;
      case '\r':
        out << "\\r";
        break;
      case '\t':
        out << "\\t";
        break;
      default:
        if (c < 0x20) {
          out << "\\u00";
          constexpr char hex[] = "0123456789abcdef";
          out << hex[c >> 4] << hex[c & 0x0f];
        } else {
          out << static_cast<char>(c);
        }
    }
  }
  return out.str();
}

std::string toJson(const std::vector<Match> &matches) {
  std::ostringstream out;
  out << "{\"items\":[";
  for (size_t i = 0; i < matches.size(); i++) {
    const auto &match = matches[i];
    if (i > 0) out << ',';
    out << "{\"category\":\"" << escapeJson(match.category)
        << "\",\"name\":\"" << escapeJson(match.name)
        << "\",\"matchType\":\"" << escapeJson(match.matchType)
        << "\",\"path\":\"" << escapeJson(match.path)
        << "\",\"detail\":\"" << escapeJson(match.detail)
        << "\"}";
  }
  out << "]}";
  return out.str();
}

std::string jStringToString(JNIEnv *env, jstring value) {
  if (value == nullptr) return {};
  const char *chars = env->GetStringUTFChars(value, nullptr);
  std::string out(chars ? chars : "");
  if (chars != nullptr) env->ReleaseStringUTFChars(value, chars);
  return out;
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_absinthe_libchecker_utils_apkcheckpack_ApkCheckPackNative_scan(
  JNIEnv *env,
  jobject,
  jstring apkPath,
  jstring packRulesJson,
  jstring sdkRulesJson,
  jlong maxEntryBytes,
  jboolean scanHardcoded
) {
  const auto totalStart = Clock::now();
  const auto inputStart = Clock::now();
  const auto path = jStringToString(env, apkPath);
  const auto packJson = jStringToString(env, packRulesJson);
  const auto sdkJson = jStringToString(env, sdkRulesJson);
  const auto inputMs = elapsedMs(inputStart);
  const auto rulesStart = Clock::now();
  const auto rules = getParsedRules(packJson, sdkJson);
  const auto rulesMs = elapsedMs(rulesStart);
  const auto matcherStart = Clock::now();
  const auto matchers = getCompiledMatchers(rules->packRules);
  const auto matcherMs = elapsedMs(matcherStart);

  std::vector<Match> matches;
  std::set<std::string> seen;
  const FileSource source(path);
  const auto scanStart = Clock::now();
  if (source.size() > 0) {
    scanSource(
      source,
      baseName(path),
      rules->packRules,
      rules->sdkRules,
      *matchers,
      static_cast<uint64_t>(std::max<jlong>(maxEntryBytes, 1024 * 1024)),
      scanHardcoded == JNI_TRUE,
      0,
      matches,
      seen
    );
  }
  const auto scanMs = elapsedMs(scanStart);
  const auto jsonStart = Clock::now();
  const std::string json = toJson(matches);
  const auto jsonMs = elapsedMs(jsonStart);
  __android_log_print(
    ANDROID_LOG_INFO,
    kLogTag,
    "native scan complete: path=%s size=%llu matches=%zu inputMs=%lld rulesMs=%lld matcherMs=%lld scanMs=%lld jsonMs=%lld totalMs=%lld hardcoded=%s",
    path.c_str(),
    static_cast<unsigned long long>(source.size()),
    matches.size(),
    static_cast<long long>(inputMs),
    static_cast<long long>(rulesMs),
    static_cast<long long>(matcherMs),
    static_cast<long long>(scanMs),
    static_cast<long long>(jsonMs),
    static_cast<long long>(elapsedMs(totalStart)),
    scanHardcoded == JNI_TRUE ? "true" : "false"
  );
  return env->NewStringUTF(json.c_str());
}
