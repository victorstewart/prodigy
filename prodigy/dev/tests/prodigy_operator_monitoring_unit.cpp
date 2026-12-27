#include <networking/includes.h>
#include <services/debug.h>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/pool.h>
#include <networking/ring.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/machine.load.h>
#include <prodigy/panel.files.h>

#include <cstdio>

static int failures = 0;

static void expect(bool condition, const char *name)
{
  std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
  failures += condition ? 0 : 1;
}

using Condition = OperatorIssueTracker::Condition;
using Kind = OperatorIssue::Kind;

static Condition condition(Kind kind, const char *subject, const char *detail, int64_t holdMs)
{
  Condition value = {};
  value.kind = kind;
  value.applicationID = 7;
  value.subject.assign(subject);
  value.detail.assign(detail);
  value.holdMs = holdMs;
  return value;
}

static void testTracker()
{
  OperatorIssueTracker tracker;
  Vector<Condition> none, budget, more;
  budget.push_back(condition(Kind::machineBudget, "web on large", "Needs 1 more", 10'000));
  more.push_back(condition(Kind::machineBudget, "web on large", "Needs 2 more", 10'000));
  const int64_t start = 1'700'000'000'000;
  expect(!tracker.observe(budget, start, true) && tracker.issues.empty(), "issue_waits_for_its_hold");
  expect(!tracker.observe(none, start + 5'000, true) && !tracker.observe(budget, start + 10'000, true) && tracker.issues.empty(),
         "issue_hold_restarts_after_a_gap");
  expect(tracker.observe(budget, start + 20'000, true) && tracker.issues.size() == 1 && tracker.issues[0].openedAtMs == start + 10'000 &&
             tracker.issues[0].resolvedAtMs == 0, "issue_opens_and_dates_from_its_start");
  expect(!tracker.observe(more, start + 25'000, true) && tracker.issues.size() == 1 && tracker.issues[0].detail.equals("Needs 2 more"_ctv),
         "issue_detail_follows_the_condition");
  expect(!tracker.observe(none, start + 30'000, true) && !tracker.observe(more, start + 60'000, true) &&
             !tracker.observe(none, start + 95'000, true) && tracker.issues[0].resolvedAtMs == 0, "issue_survives_a_short_absence");
  expect(tracker.observe(none, start + 155'000, true) && tracker.issues[0].resolvedAtMs == start + 95'000, "issue_resolves_when_it_stays_away");
  expect(!tracker.observe(more, start + 160'000, true) && tracker.observe(more, start + 170'000, true) && tracker.issues.size() == 2 &&
             tracker.issues[1].id > tracker.issues[0].id && operatorIssuesValid(tracker.issues), "issue_reopens_as_a_new_one");
  expect(tracker.observe(more, start + 155'000 + OperatorIssueTracker::keepResolvedMs, true) && tracker.issues.size() == 1,
         "resolved_issue_is_dropped_after_a_week");

  // A new master knows the issues but not yet the cluster.
  OperatorIssueTracker successor;
  successor.issues = tracker.issues;
  expect(!successor.observe(none, start + 1'000'000, false) && !successor.observe(none, start + 1'200'000, false) &&
             successor.issues[0].resolvedAtMs == 0, "issue_is_not_resolved_by_a_master_that_is_still_learning");
  expect(!successor.observe(none, start + 1'300'000, true) && successor.observe(none, start + 1'360'000, true) &&
             successor.issues[0].resolvedAtMs != 0, "issue_resolves_once_the_new_master_is_settled");

  OperatorIssueTracker full;
  Vector<Condition> many;
  for (uint32_t index = 0; index < OperatorIssue::maximumIssues + 5; ++index)
    many.push_back(condition(Kind::machineHardware, std::to_string(index).c_str(), "", 0));
  (void)full.observe(many, start, true);
  expect(full.issues.size() == OperatorIssue::maximumIssues && operatorIssuesValid(full.issues), "open_issues_are_bounded");
  String longText = {};
  for (int index = 0; index < 2000; ++index) longText.append('x');
  Condition wide = condition(Kind::deploymentFailed, "a", "", 0);
  wide.subject.assign(longText);
  wide.detail.assign(longText);
  Vector<Condition> wides;
  wides.push_back(wide);
  OperatorIssueTracker cut;
  expect(cut.observe(wides, start, true) && operatorIssuesValid(cut.issues) && !cut.observe(wides, start + 1, true) && cut.issues.size() == 1,
         "long_issue_text_is_cut_and_still_one_issue");
  expect(operatorRoleForIssue(Kind::machineBudget) == OperatorRole::operatorRole && operatorRoleForIssue(Kind::credential) == OperatorRole::operatorRole &&
             operatorRoleForIssue(Kind::deploymentFailed) == OperatorRole::viewer && operatorRoleForTopic(MothershipTopic::monitorCluster) == OperatorRole::viewer,
         "issue_roles");
}

static void testLoad()
{
  uint64_t busy = 0, total = 0, available = 0, received = 0, sent = 0;
  expect(prodigyParseLoadCPU("cpu  100 0 50 800 50 5 5 10 7 0\ncpu0 1 1 1 1\n", busy, total) && total == 1020 && busy == 170, "cpu_line_parses");
  expect(!prodigyParseLoadCPU("cpu0 1 2 3 4\n", busy, total) && !prodigyParseLoadCPU("", busy, total), "cpu_line_is_required");
  expect(prodigyParseLoadMemory("MemTotal:       2048 kB\nMemFree: 1 kB\nMemAvailable:    1024 kB\n", total, available) && total == 2048 * 1024 &&
             available == 1024 * 1024 && !prodigyParseLoadMemory("MemTotal: 1 kB\n", total, available), "memory_parses");
  const char *net = "Inter-|   Receive\n face |bytes\n    lo: 9 9 9 9 9 9 9 9 9 9 9\n  eth0:1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n eth01: 5 1 0 0 0 0 0 0 6 1\n";
  expect(prodigyParseLoadNetwork(net, "eth0", received, sent) && received == 1000 && sent == 2000 &&
             prodigyParseLoadNetwork(net, "eth01", received, sent) && sent == 6 && !prodigyParseLoadNetwork(net, "eth", received, sent) &&
             !prodigyParseLoadNetwork(net, "", received, sent), "network_interface_parses");

  MachineLoadSample before = {}, after = {};
  before.monotonicMs = 10'000;
  before.cpuBusyTicks = 100;
  before.cpuTotalTicks = 1000;
  before.receivedBytes = 5'000;
  before.sentBytes = 9'000;
  before.containers.push_back({0x11, 1'000'000, 5, false});
  before.containers.push_back({0x12, 9'000'000, 5, false});
  after = before;
  after.monotonicMs = 12'000;
  after.cpuBusyTicks = 350;
  after.cpuTotalTicks = 2000;
  after.memoryTotalBytes = 100;
  after.memoryAvailableBytes = 40;
  after.receivedBytes = 7'000;
  after.sentBytes = 1; // the interface came back
  after.containers[0].cpuUsec = 4'000'000;
  after.containers[1].cpuUsec = 10; // restarted
  after.containers.push_back({0x13, 77, 6, true});
  MachineLoad load = {};
  operatorMachineLoad(&before, after, load);
  expect(load.spanMs == 2000 && load.cpuPermille == 250 && load.memoryUsedBytes == 60 && load.receivedBytesPerSecond == 1000 && load.sentBytesPerSecond == 0,
         "machine_rates");
  expect(load.containers.size() == 3 && load.containers[0].cpuMillis == 1500 && load.containers[1].cpuMillis == 0 && load.containers[2].cpuMillis == 0 &&
             load.containers[2].offersMetrics, "container_rates");
  MachineLoad first = {};
  operatorMachineLoad(nullptr, after, first);
  expect(first.spanMs == 0 && first.cpuPermille == 0 && first.memoryUsedBytes == 60 && first.containers.size() == 3, "first_sample_has_no_rates");

  OperatorMonitoring reply = {}, decoded = {};
  reply.action = OperatorMonitoring::Action::load;
  reply.machines.push_back(load);
  String bytes = {};
  BitseryEngine::serialize(bytes, reply);
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded.machines.size() == 1 && decoded.machines[0].containers.size() == 3 &&
             decoded.machines[0].containers[0].cpuMillis == 1500, "load_reply_round_trips");
#ifdef __linux__
  MachineLoadSample live = {};
  prodigySampleMachineLoad("lo"_ctv, "/"_ctv, live);
  expect(live.cpuTotalTicks > 0 && live.cpuBusyTicks <= live.cpuTotalTicks && live.memoryTotalBytes > live.memoryAvailableBytes &&
             live.memoryAvailableBytes > 0 && live.storageTotalBytes > 0, "this_machine_can_be_sampled");
#endif
}

static ProdigyApplicationMetric metric(const char *name, double value)
{
  ProdigyApplicationMetric result = {};
  result.group.assign("Users"_ctv);
  result.name.assign(name);
  result.value = value;
  return result;
}

static void testMetrics()
{
  Vector<ProdigyApplicationMetric> metrics, decoded;
  metrics.push_back(metric("New today", 42));
  metrics.back().stepSeconds = 86'400;
  metrics.back().history.push_back(30);
  metrics.back().history.push_back(35.5);
  metrics.push_back(metric("Revenue", 12.25));
  metrics.back().unit = ProdigyApplicationMetric::Unit::dollars;
  String bytes = {};
  expect(ProdigyWire::serializeApplicationMetrics(bytes, metrics) && ProdigyWire::deserializeApplicationMetrics(bytes.data(), bytes.size(), decoded) &&
             decoded.size() == 2 && decoded[0].value == 42 && decoded[0].history.size() == 2 && decoded[0].history[1] == 35.5 &&
             decoded[1].name.equals("Revenue"_ctv) && decoded[1].unit == ProdigyApplicationMetric::Unit::dollars, "metrics_round_trip");
  bool refused = true;
  for (uint64_t size = 0; size < bytes.size(); ++size) refused &= !ProdigyWire::deserializeApplicationMetrics(bytes.data(), size, decoded);
  String extra = bytes;
  extra.append('x');
  refused &= !ProdigyWire::deserializeApplicationMetrics(extra.data(), extra.size(), decoded);
  expect(refused, "metrics_reject_truncation_and_trailing_bytes");

  const auto malformed = [&](auto change) {
    Vector<ProdigyApplicationMetric> one;
    one.push_back(metric("a", 1));
    change(one[0]);
    String output = {};
    return !ProdigyWire::serializeApplicationMetrics(output, one) && output.size() == 0;
  };
  expect(malformed([](auto& m) { m.name.clear(); }) && malformed([](auto& m) { m.name.assign("a\nb"_ctv); }) &&
             malformed([](auto& m) { m.value = std::numeric_limits<double>::infinity(); }) && malformed([](auto& m) { m.stepSeconds = 5; }) &&
             malformed([](auto& m) { m.history.push_back(1); }), "metrics_reject_malformed_values");

  using namespace ProdigyIngressValidation;
  const auto accepted = [&](const String& body, bool toHub) {
    String frame = {};
    ProdigyWire::constructPackedFrame(frame, ContainerTopic::applicationMetrics, body);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return toHub ? validateContainerPayloadForHub(message->topic, message->args, message->terminal())
                 : validateContainerPayloadForNeuron(message->topic, message->args, message->terminal());
  };
  String request = {}, answer = {};
  ProdigyWire::Writer(request).u64(9);
  answer.append(request);
  answer.append(bytes);
  expect(accepted(String {}, false) && accepted(answer, false) && !accepted(request, false) && accepted(request, true) && !accepted(String {}, true) &&
             !accepted(answer, true), "metrics_frames_are_validated_by_direction");

  // Panels: a request and its answer, each valid in one direction only.
  ProdigyPanelRequest target = {};
  target.offset = 512;
  target.target.assign("/globe/globe.wasm?v=2"_ctv);
  ProdigyPanelAnswer part = {};
  part.status = 200;
  part.totalBytes = 514;
  part.bytes.assign("ab"_ctv);
  String panelRequest = {}, panelAnswer = {}, body = {};
  ProdigyPanelRequest gotRequest = {};
  ProdigyPanelAnswer gotAnswer = {};
  bool panels = ProdigyWire::serializePanelRequest(panelRequest, target) && ProdigyWire::serializePanelAnswer(panelAnswer, part) &&
                ProdigyWire::deserializePanelRequest(panelRequest.data(), panelRequest.size(), gotRequest) &&
                ProdigyWire::deserializePanelAnswer(panelAnswer.data(), panelAnswer.size(), gotAnswer);
  expect(panels && gotRequest.offset == 512 && gotRequest.target.equals(target.target) && gotAnswer.status == 200 && gotAnswer.totalBytes == 514 &&
             gotAnswer.bytes.equals("ab"_ctv) && gotAnswer.valid(512) && !gotAnswer.valid(513), "panel_reads_round_trip");
  bool refusedPanels = true;
  for (const char *bad : {"", "globe", "/a b", "/a\n"})
  {
    target.target.assign(bad);
    refusedPanels &= !ProdigyWire::serializePanelRequest(body, target);
  }
  part.totalBytes = 1;
  refusedPanels &= !ProdigyWire::serializePanelAnswer(body, part);
  part.totalBytes = 514;
  part.status = 0;
  refusedPanels &= !ProdigyWire::serializePanelAnswer(body, part);
  expect(refusedPanels, "panel_reads_reject_malformed_values");
  const auto panelFrame = [&](const String& encoded, bool toHub) {
    String payload = {}, frame = {};
    ProdigyWire::Writer(payload).u64(9);
    payload.append(encoded);
    ProdigyWire::constructPackedFrame(frame, ContainerTopic::panel, payload);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return toHub ? validateContainerPayloadForHub(message->topic, message->args, message->terminal())
                 : validateContainerPayloadForNeuron(message->topic, message->args, message->terminal());
  };
  expect(panelFrame(panelRequest, true) && panelFrame(panelAnswer, false) && !panelFrame(String {}, true) && !panelFrame(String {}, false),
         "panel_frames_are_validated_by_direction");
  OperatorPanelExchange exchange = {};
  expect(operatorPanelRequestValid(exchange), "panel_list_request_is_valid");
  exchange.applicationID = 3;
  expect(!operatorPanelRequestValid(exchange), "only_a_panel_read_names_an_application");
  exchange.action = OperatorPanelExchange::Action::read;
  expect(!operatorPanelRequestValid(exchange), "a_panel_read_needs_a_target");
  exchange.target.assign("/globe/"_ctv);
  exchange.sequence = 5;
  String exchanged = {}, exchangeFrame = {};
  BitseryEngine::serialize(exchanged, exchange);
  Message::construct(exchangeFrame, MothershipTopic::panel, exchanged);
  auto *exchangeMessage = reinterpret_cast<Message *>(exchangeFrame.data());
  expect(operatorPanelRequestValid(exchange) && validateMothershipPayload(exchangeMessage->topic, exchangeMessage->args, exchangeMessage->terminal()) &&
             operatorRoleForTopic(MothershipTopic::panel) == OperatorRole::viewer, "panel_request_passes_ingress");
  exchange.bytes.assign("x"_ctv);
  expect(!operatorPanelRequestValid(exchange), "a_panel_request_carries_no_answer");

  static_assert(uint16_t(MothershipTopic::resumeOSUpdates) == 89);
  ResumeOSUpdates resume = {}, resumed = {};
  expect(!resume.requestValid(), "resume_os_updates_names_a_cluster");
  resume.clusterUUID = 7;
  String resumeBytes = {}, resumeFrame = {};
  BitseryEngine::serialize(resumeBytes, resume);
  Message::construct(resumeFrame, MothershipTopic::resumeOSUpdates, resumeBytes);
  auto *resumeMessage = reinterpret_cast<Message *>(resumeFrame.data());
  expect(BitseryEngine::deserializeSafe(resumeBytes, resumed) && resumed.requestValid() && resumed.clusterUUID == 7 &&
             validateMothershipPayload(resumeMessage->topic, resumeMessage->args, resumeMessage->terminal()) &&
             !validateMothershipPayload(resumeMessage->topic, resumeMessage->args, resumeMessage->terminal() - 1) &&
             std::strcmp(prodigyMothershipTopicName(MothershipTopic::resumeOSUpdates), "resumeOSUpdates") == 0,
         "resume_os_updates_request_passes_ingress");
  // An enrolled device gets no part in changing a rollout.
  expect(operatorRoleForTopic(MothershipTopic::resumeOSUpdates) == operatorRoleForTopic(MothershipTopic::configure),
         "resume_os_updates_is_for_the_owner");

  char directory[] = "/tmp/prodigy-panel-XXXXXX";
  const std::string root = ::mkdtemp(directory);
  (void)::mkdir((root + "/globe").c_str(), 0700);
  if (FILE *file = std::fopen((root + "/globe/index.html").c_str(), "w")) { std::fputs("hello", file); std::fclose(file); }
  (void)::symlink("/etc/passwd", (root + "/globe/link").c_str());
  const auto file = [&](const char *name, uint64_t offset) {
    String text = {};
    text.assign(name);
    prodigyReadPanelFile(root.c_str(), text, offset, gotAnswer);
    return gotAnswer.status;
  };
  expect(file("/globe/?a=1", 2) == 200 && gotAnswer.totalBytes == 5 && gotAnswer.bytes.equals("llo"_ctv) && file("/globe/index.html", 5) == 200 &&
             gotAnswer.bytes.size() == 0, "panel_files_are_read_in_parts");
  expect(file("/globe/index.html", 6) == 404 && file("/globe", 0) == 404 && file("/globe/link", 0) == 404 && file("/globe/../globe/index.html", 0) == 404 &&
             file("/none", 0) == 404, "panel_files_stay_in_their_directory");
  for (const char *name : {"/globe/index.html", "/globe/link"}) (void)::unlink((root + name).c_str());
  (void)::rmdir((root + "/globe").c_str());
  (void)::rmdir(root.c_str());

  OperatorMonitoring query = {};
  expect(operatorMonitoringRequestValid(query), "issues_request_is_valid");
  query.applicationID = 3;
  expect(!operatorMonitoringRequestValid(query), "only_metrics_name_an_application");
  query.action = OperatorMonitoring::Action::applicationMetrics;
  String serialized = {}, frame = {};
  BitseryEngine::serialize(serialized, query);
  Message::construct(frame, MothershipTopic::monitorCluster, serialized);
  auto *message = reinterpret_cast<Message *>(frame.data());
  expect(operatorMonitoringRequestValid(query) && serialized.size() <= OperatorMonitoring::maximumRequestBytes &&
             validateMothershipPayload(message->topic, message->args, message->terminal()), "monitor_request_passes_ingress");

  query = {};
  query.action = OperatorMonitoring::Action::budgets;
  expect(operatorMonitoringRequestValid(query), "budgets_request_is_valid");
  OperatorMachineBudget& budget = query.budgets.emplace_back();
  budget.schema.assign("large"_ctv);
  budget.budget = 5;
  budget.machines = 3;
  expect(!operatorMonitoringRequestValid(query), "a_request_carries_no_budgets");
  OperatorMonitoring read = {};
  serialized.clear();
  BitseryEngine::serialize(serialized, query);
  expect(BitseryEngine::deserializeSafe(serialized, read) && read.budgets.size() == 1 && read.budgets[0].schema.equals("large"_ctv) &&
             read.budgets[0].budget == 5 && read.budgets[0].machines == 3, "budgets_round_trip");
}

int main()
{
  testTracker();
  testLoad();
  testMetrics();
  std::fprintf(stderr, "failures=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
