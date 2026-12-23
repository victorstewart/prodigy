// practice_cluster PORT STATE_FILE [viewer|operator|admin] [PANEL_PORT]
//
// Serves a pretend cluster on 127.0.0.1 and prints one enrollment link. A
// device that uses it is approved six seconds after it shows its code.

#include <prodigy/apps/operator/practice/practice.cluster.h>

int main(int argc, char *argv[])
{
  OperatorRole role = OperatorRole::administrator;
  String wanted = {};
  wanted.assign(argc > 3 ? argv[3] : "admin");
  if (argc < 3 || !parseOperatorRole(wanted, role))
  {
    std::fprintf(stderr, "practice_cluster PORT STATE_FILE [viewer|operator|admin] [PANEL_PORT]\n");
    return 1;
  }
  PracticeCluster cluster;
  cluster.approveAfterMs = 6000;
  if (argc > 4) cluster.panelPort = uint16_t(std::atoi(argv[4]));
  String failure = {};
  if (!cluster.start(uint16_t(std::atoi(argv[1])), argv[2], failure))
  {
    std::fprintf(stderr, "practice cluster failed: %s\n", failure.c_str());
    return 1;
  }
  std::printf("%s\n", cluster.link(role).c_str());
  std::fflush(stdout);
  for (;;) ::pause();
}
