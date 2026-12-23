#pragma once

// Serves a panel's files from a directory of the container's own image, for
// an application that answers NeuronHubDispatch::panelRequested.

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <string_view>

#include <prodigy/types.h>

// Fills answer with the part of root + target that starts at offset. A target
// that ends in "/" names its index.html, and a query is ignored. The status is
// 404 for anything that is not a regular file below root.
static inline void prodigyReadPanelFile(const char *root, const String& target, uint64_t offset, ProdigyPanelAnswer& answer)
{
  answer = {};
  answer.status = 404;
  std::string_view path(reinterpret_cast<const char *>(target.data()), size_t(target.size()));
  path = path.substr(0, path.find('?'));
  if (path.empty() || path.front() != '/' || path.find("/.") != std::string_view::npos) return;
  std::string name = std::string(root) + std::string(path);
  if (name.back() == '/') name += "index.html";
  const int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  struct stat info = {};
  if (fd >= 0 && ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size >= 0 && offset <= uint64_t(info.st_size))
  {
    const uint64_t wanted = std::min<uint64_t>(uint64_t(info.st_size) - offset, ProdigyPanelAnswer::maximumBytes);
    answer.bytes.reserve(wanted);
    while (answer.bytes.size() < wanted)
    {
      const ssize_t got = ::pread(fd, answer.bytes.pTail(), wanted - answer.bytes.size(), off_t(offset + answer.bytes.size()));
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) break;
      answer.bytes.advance(got);
    }
    if (answer.bytes.size() == wanted)
    {
      answer.status = 200;
      answer.totalBytes = uint64_t(info.st_size);
    }
    else
    {
      answer.bytes.clear();
      answer.status = 500;
    }
  }
  if (fd >= 0) ::close(fd);
}
