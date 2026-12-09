#pragma once

#include <networking/includes.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>

// Create `path` and every missing ancestor with `mode`. A single mkdir/mkdirat
// fails with ENOENT when an ancestor is absent (for example a fresh machine
// without /var/lib/prodigy), so Prodigy state and log directories go through
// this helper instead. A component that already exists must resolve to a
// directory. Every failure is named with the component and errno; callers
// must not ignore the result.
static inline bool prodigyEnsureDirectoryTree(const String& path, mode_t mode, String *failureReport = nullptr)
{
  std::string text(reinterpret_cast<const char *>(path.data()), path.size());
  // Some String views carry their terminator in size().
  while (text.empty() == false && text.back() == '\0')
  {
    text.pop_back();
  }
  while (text.size() > 1 && text.back() == '/')
  {
    text.pop_back();
  }
  if (text.empty())
  {
    if (failureReport)
    {
      failureReport->assign("directory path is empty"_ctv);
    }
    return false;
  }

  String pathText = {};
  pathText.assign(text.c_str());
  size_t position = (text[0] == '/') ? 1 : 0;
  while (true)
  {
    const size_t slash = text.find('/', position);
    const std::string component = text.substr(0, slash == std::string::npos ? text.size() : slash);
    position = (slash == std::string::npos) ? text.size() : slash + 1;
    if (component.empty() == false && component.back() != '/')
    {
      if (::mkdir(component.c_str(), mode) != 0)
      {
        const int createErrno = errno;
        struct stat status = {};
        const bool exists = (::stat(component.c_str(), &status) == 0);
        if (exists && S_ISDIR(status.st_mode) == false)
        {
          if (failureReport)
          {
            String componentText = {};
            componentText.assign(component.c_str());
            failureReport->snprintf<"failed to create directory {}: {} exists and is not a directory"_ctv>(pathText, componentText);
          }
          return false;
        }
        if (exists == false)
        {
          if (failureReport)
          {
            String componentText = {};
            String reason = {};
            componentText.assign(component.c_str());
            reason.assign(strerror(createErrno));
            failureReport->snprintf<"failed to create directory {}: mkdir {} errno={itoa}({})"_ctv>(
                pathText, componentText, uint64_t(createErrno), reason);
          }
          return false;
        }
        // EEXIST, or a refusal (read-only filesystem, permissions) on a
        // directory that is already present: this component is usable.
      }
    }
    if (slash == std::string::npos)
    {
      break;
    }
  }
  return true;
}
