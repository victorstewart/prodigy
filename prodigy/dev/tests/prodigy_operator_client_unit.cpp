// The operator apps' device client against the Brain's own listener.

#include <prodigy/apps/operator/practice/practice.cluster.h>
#include <prodigy/apps/operator/client/operator.client.h>
#include <cstdio>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}

static std::string ask(ProdigyOperatorSession *session, const char *question, const char *text = "", int64_t number = 0, const char *operation = "")
{
  char *answer = prodigy_operator_call(session, question, text, number, operation);
  std::string out = answer ? answer : "";
  prodigy_operator_free(answer);
  return out;
}

static bool has(const std::string& text, const char *part) { return text.find(part) != std::string::npos; }

static ProdigyOperatorSession *connect(const ProdigyOperatorPeer& peer)
{
  char *failure = nullptr;
  ProdigyOperatorSession *session = prodigy_operator_connect(&peer, &failure);
  prodigy_operator_free(failure);
  return session;
}

static std::string enroll(PracticeCluster& cluster, OperatorRole role, ProdigyOperatorPeer& peer, uint32_t& code)
{
  std::array<uint8_t, 32> secret = {}, publicKey = {};
  const auto invitation = cluster.invite(role, secret);
  peer.kind = PRODIGY_OPERATOR_ENROLLMENT;
  prodigyManagementPut128(peer.cluster, cluster.clusterUUID);
  std::memcpy(peer.cluster_key, cluster.key.publicKey.data(), 32);
  prodigyManagementPut128(peer.identity, invitation.invitationID);
  std::memcpy(peer.secret, secret.data(), 32);
  expect(prodigy_operator_generate_key(peer.private_key, publicKey.data()) && prodigy_operator_code(&peer, &code), "device_key_and_code");
  ProdigyOperatorSession *session = connect(peer);
  if (!session) return "";
  const std::string answer = ask(session, "claim", "Test \"phone\"");
  if (has(answer, "approved"))
  {
    peer.kind = PRODIGY_OPERATOR_DEVICE;
    std::memset(peer.secret, 0, 32);
  }
  prodigy_operator_close(session);
  return answer;
}

int main(void)
{
  PracticeCluster cluster;
  cluster.approveAfterMs = 0;
  String failure = {};
  expect(cluster.start(0, "", failure), "practice_cluster_starts");
  const std::string addresses = "127.0.0.1:1,127.0.0.1:" + std::to_string(cluster.port());

  ProdigyOperatorPeer admin = {}, viewer = {}, late = {};
  admin.addresses = viewer.addresses = late.addresses = addresses.c_str();
  uint32_t code = 0;
  std::string answer = enroll(cluster, OperatorRole::administrator, admin, code);
  expect(has(answer, "\"ok\":true") && has(answer, "\"state\":\"approved\"") && has(answer, "Test \\\"phone\\\""), "device_enrolls_past_a_dead_address");
  expect(has(enroll(cluster, OperatorRole::viewer, viewer, code), "\"role\":\"viewer\""), "viewer_enrolls");

  ProdigyOperatorSession *session = connect(admin);
  expect(session != nullptr, "enrolled_device_connects");
  if (!session) return 1;
  answer = ask(session, "report");
  expect(has(answer, "\"name\":\"Web\"") && has(answer, "EPYC") && has(answer, "\"schema\":\"large\"") && has(answer, "\"healthy\":8"), "report");
  expect(has(answer, "\"kind\":\"NVMe\",\"sizeMB\":1945600,\"usedPercent\":3}"), "report_tells_the_drives_wear");
  answer = ask(session, "load");
  expect(has(answer, "\"cpuPermille\":") && has(answer, "\"offersMetrics\":true"), "load");
  answer = ask(session, "metrics", "", 6);
  expect(has(answer, "\"name\":\"New users today\"") && has(answer, "\"history\":[212,198"), "metrics");
  expect(has(ask(session, "metrics", "", 1), "no container offers metrics"), "metrics_failure_is_told");
  expect(has(ask(session, "issues"), "\"kind\":\"machineBudget\""), "issues");
  expect(has(ask(session, "budgets"), "\"budget\":6"), "budgets");
  const char *operation = "11111111-2222-4333-8444-555555555555";
  expect(has(ask(session, "raise", "large", 1, operation), "\"budget\":7"), "budget_is_raised");
  expect(has(ask(session, "raise", "large", 1, operation), "\"budget\":7"), "a_retry_raises_it_once");
  expect(has(ask(session, "raise", "large", 1, "no"), "\"ok\":false"), "a_raise_needs_an_operation");
  // The change commits but the Brain cannot say so: the app must repeat this
  // operation, as after a lost connection, and not start another.
  operation = "11111111-2222-4333-8444-666666666666";
  cluster.unsureRaises = 1;
  expect(has(ask(session, "raise", "large", 1, operation), "\"lost\":true"), "an_unknown_raise_is_not_a_refusal");
  prodigy_operator_close(session);
  session = connect(admin);
  if (!session) return 1;
  expect(has(ask(session, "raise", "large", 1, operation), "\"budget\":8"), "repeating_an_unknown_raise_raises_it_once");
  expect(has(ask(session, "raise", "small", 1, operation), "\"lost\":false"), "a_refused_raise_is_final");

  // A second device waits for this administrator.
  cluster.approveAfterMs = -1;
  answer = enroll(cluster, OperatorRole::operatorRole, late, code);
  expect(has(answer, "\"state\":\"claimed\""), "device_waits_for_approval");
  answer = ask(session, "devices");
  expect(has(answer, ("\"code\":" + std::to_string(code)).c_str()), "administrator_sees_the_same_code");
  const size_t at = answer.find("\"id\":\"", answer.find("\"waiting\":"));
  const std::string id = at == std::string::npos ? "" : answer.substr(at + 6, 32);
  expect(has(ask(session, "approve", id.c_str(), (code + 1) % 1'000'000), "do not match"), "wrong_code_is_refused");
  expect(has(ask(session, "approve", id.c_str(), code), "\"ok\":true"), "administrator_approves");
  late.kind = PRODIGY_OPERATOR_DEVICE;
  std::memset(late.secret, 0, 32);
  ProdigyOperatorSession *second = connect(late);
  expect(second && has(ask(second, "self"), "\"role\":\"operator\""), "approved_device_connects");
  prodigy_operator_close(second);
  expect(has(ask(session, "revoke", id.c_str()), "\"ok\":true"), "administrator_revokes");
  expect(connect(late) == nullptr, "revoked_device_is_refused");

  ProdigyOperatorSession *limited = connect(viewer);
  answer = limited ? ask(limited, "issues") : "";
  expect(has(answer, "machineUnavailable") && !has(answer, "machineBudget"), "viewer_sees_only_health_issues");
  expect(limited && has(ask(limited, "budgets"), "requires the operator role"), "viewer_cannot_read_budgets");
  expect(limited && has(ask(limited, "devices"), "requires the admin role"), "viewer_cannot_list_devices");
  expect(limited && has(ask(limited, "raise", "large", 1, operation), "\"lost\":true"), "viewer_cannot_raise");
  prodigy_operator_close(limited);

  ProdigyOperatorPeer wrong = admin;
  wrong.private_key[4] ^= 1;
  expect(connect(wrong) == nullptr, "another_key_is_refused");
  wrong = admin;
  wrong.cluster_key[4] ^= 1;
  expect(connect(wrong) == nullptr, "another_cluster_is_refused");
  prodigy_operator_close(session);

  // Something accepts the connection and never answers, as behind a slow network.
  const int silent = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  expect(::bind(silent, reinterpret_cast<sockaddr *>(&address), length) == 0 && ::listen(silent, 1) == 0 &&
             ::getsockname(silent, reinterpret_cast<sockaddr *>(&address), &length) == 0, "silent_listener_starts");
  const std::string unanswered = "127.0.0.1:" + std::to_string(ntohs(address.sin_port));
  wrong = admin;
  wrong.addresses = unanswered.c_str();
  char *reason = nullptr;
  session = prodigy_operator_connect(&wrong, &reason);
  const std::string why = reason ? reason : "";
  prodigy_operator_free(reason);
  expect(!session && has(why, "Could not reach") && !has(why, "did not accept"), "no_answer_is_not_a_refusal");
  ::close(silent);
  std::printf("failures=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
