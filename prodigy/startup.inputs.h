#pragma once

#include <cstring>

#include <networking/includes.h>

// First-boot inputs carry bootstrap SSH keys and cluster authority. They are
// accepted only from private files: process arguments are readable by every
// local user through /proc/<pid>/cmdline.

class ProdigyStartupArguments {
public:

  bool haveNetdev = false;
  String netdev;
  String bootJSONPath;
  String transportTLSJSONPath;
  bool persistOnly = false;
  bool printBootState = false;
  bool resetBrainSnapshot = false;
};

// Arguments that the runtime itself consumes later (for example --isolated)
// are left for Prodigy::prepare.
static inline bool prodigyParseStartupArguments(int argc, char *argv[], ProdigyStartupArguments& arguments, String& failure)
{
  arguments = {};
  failure.clear();

  for (int i = 1; i < argc; ++i)
  {
    const char *arg = argv[i];

    if (std::strncmp(arg, "--netdev=", 9) == 0)
    {
      arguments.haveNetdev = true;
      arguments.netdev.assign(arg + 9);
    }
    else if (std::strcmp(arg, "--boot-json") == 0 || std::strncmp(arg, "--boot-json=", 12) == 0)
    {
      failure.assign("--boot-json is not accepted because process arguments are visible to every local user; use --boot-json-path with a private file"_ctv);
      return false;
    }
    else if (std::strncmp(arg, "--boot-json-path=", 17) == 0)
    {
      arguments.bootJSONPath.assign(arg + 17);
    }
    else if (std::strcmp(arg, "--persist-only") == 0)
    {
      arguments.persistOnly = true;
    }
    else if (std::strncmp(arg, "--transport-tls-json-path=", 26) == 0)
    {
      arguments.transportTLSJSONPath.assign(arg + 26);
    }
    else if (std::strcmp(arg, "--reset-brain-snapshot") == 0)
    {
      arguments.resetBrainSnapshot = true;
    }
    else if (std::strcmp(arg, "--print-boot-state") == 0)
    {
      arguments.printBootState = true;
    }
  }

  return true;
}
