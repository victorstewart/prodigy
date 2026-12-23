#pragma once

// Conditions of a cluster that need a person, kept by the master Brain and
// shown to operator devices. See prodigy/operator.monitoring.h.

#include <algorithm>
#include <map>
#include <string>
#include <prodigy/operator.devices.h>

struct OperatorIssue {
  enum class Kind : uint8_t {
    machineBudget = 1,  // an application needs machines its budget refuses
    machineUnavailable, // a machine stopped answering
    machineHardware,    // a machine reports failed hardware
    deploymentFailed,   // a deployment ended in failure
    applicationDegraded, // fewer healthy containers than wanted
    credential          // a credential fails or expires soon
  };
  static constexpr uint32_t maximumIssues = 256;
  static constexpr uint32_t textLimit = 512;

  uint64_t id = 0; // increases; never reused by a cluster
  Kind kind = Kind::machineBudget;
  uint16_t applicationID = 0;
  // What the issue is about, stable while it is open: one open issue per
  // (kind, subject).
  String subject;
  String detail;
  int64_t openedAtMs = 0;
  int64_t resolvedAtMs = 0; // 0 while open

  bool operator==(const OperatorIssue& other) const
  {
    return id == other.id && kind == other.kind && applicationID == other.applicationID && subject.equals(other.subject) &&
           detail.equals(other.detail) && openedAtMs == other.openedAtMs && resolvedAtMs == other.resolvedAtMs;
  }
};

static inline const char *operatorIssueKindName(OperatorIssue::Kind kind)
{
  using Kind = OperatorIssue::Kind;
  switch (kind)
  {
    case Kind::machineBudget: return "machineBudget";
    case Kind::machineUnavailable: return "machineUnavailable";
    case Kind::machineHardware: return "machineHardware";
    case Kind::deploymentFailed: return "deploymentFailed";
    case Kind::applicationDegraded: return "applicationDegraded";
    case Kind::credential: return "credential";
  }
  return "unknown";
}

// Viewers see what is unhealthy. Budgets and credentials are for the roles
// that can act on them.
static constexpr OperatorRole operatorRoleForIssue(OperatorIssue::Kind kind)
{
  using Kind = OperatorIssue::Kind;
  switch (kind)
  {
    case Kind::machineUnavailable:
    case Kind::machineHardware:
    case Kind::deploymentFailed:
    case Kind::applicationDegraded: return OperatorRole::viewer;
    default: return OperatorRole::operatorRole;
  }
}

template <typename S>
static void serialize(S&& serializer, OperatorIssue& issue)
{
  serializer.value8b(issue.id);
  serializer.value1b(issue.kind);
  serializer.value2b(issue.applicationID);
  serializer.text1b(issue.subject, OperatorIssue::textLimit);
  serializer.text1b(issue.detail, OperatorIssue::textLimit);
  serializer.value8b(issue.openedAtMs);
  serializer.value8b(issue.resolvedAtMs);
}

// Canonical by ID.
static inline bool operatorIssuesValid(const Vector<OperatorIssue>& issues)
{
  if (issues.size() > OperatorIssue::maximumIssues) return false;
  uint64_t previous = 0;
  for (const OperatorIssue& issue : issues)
  {
    if (issue.id <= previous || issue.kind < OperatorIssue::Kind::machineBudget || issue.kind > OperatorIssue::Kind::credential ||
        issue.subject.size() == 0 || issue.subject.size() > OperatorIssue::textLimit || issue.detail.size() > OperatorIssue::textLimit ||
        issue.openedAtMs <= 0 || issue.resolvedAtMs < 0) return false;
    previous = issue.id;
  }
  return true;
}

// Turns the conditions seen now into issues that open and resolve. A
// condition must last before it opens an issue, and stay away before the
// issue resolves, so a restart or a flapping container raises nothing.
class OperatorIssueTracker {
public:

  struct Condition {
    OperatorIssue::Kind kind = OperatorIssue::Kind::machineBudget;
    uint16_t applicationID = 0;
    String subject;
    String detail;
    int64_t holdMs = 0; // how long it must last before it is an issue
  };

  static constexpr int64_t quietMs = 60 * 1000;
  static constexpr int64_t keepResolvedMs = 7LL * 24 * 60 * 60 * 1000;

  Vector<OperatorIssue> issues;

  void clear(void)
  {
    issues.clear();
    since.clear();
    absent.clear();
  }

  // settled is false while a new master is still learning the cluster's state:
  // issues may open but none resolves. Answers whether an issue opened,
  // resolved or was dropped.
  bool observe(const Vector<Condition>& conditions, int64_t nowMs, bool settled)
  {
    bool changed = false;
    std::map<std::string, int64_t> seen;
    for (const Condition& condition : conditions)
    {
      String subject = {};
      assign(subject, condition.subject);
      const std::string key = keyOf(condition.kind, subject);
      const auto earlier = since.find(key);
      const int64_t first = earlier == since.end() ? nowMs : earlier->second;
      seen.emplace(key, first);
      OperatorIssue *open = nullptr;
      for (OperatorIssue& issue : issues)
        if (issue.resolvedAtMs == 0 && issue.kind == condition.kind && issue.subject.equals(subject)) open = &issue;
      if (open != nullptr)
      {
        assign(open->detail, condition.detail);
        absent.erase(open->id);
        continue;
      }
      if (nowMs - first < condition.holdMs || !makeRoom()) continue;
      OperatorIssue issue = {};
      issue.id = std::max<uint64_t>(uint64_t(nowMs), lastID + 1);
      for (const OperatorIssue& other : issues) issue.id = std::max(issue.id, other.id + 1);
      lastID = issue.id;
      issue.kind = condition.kind;
      issue.applicationID = condition.applicationID;
      issue.subject = std::move(subject);
      assign(issue.detail, condition.detail);
      issue.openedAtMs = first;
      issues.push_back(std::move(issue));
      changed = true;
    }
    since = std::move(seen);
    for (uint32_t index = 0; index < issues.size();)
    {
      OperatorIssue& issue = issues[index];
      if (issue.resolvedAtMs != 0)
      {
        if (nowMs - issue.resolvedAtMs <= keepResolvedMs) { ++index; continue; }
        issues.erase(issues.begin() + index);
        changed = true;
        continue;
      }
      if (settled && !since.contains(keyOf(issue.kind, issue.subject)))
      {
        const int64_t gone = absent.try_emplace(issue.id, nowMs).first->second;
        if (nowMs - gone >= quietMs)
        {
          issue.resolvedAtMs = gone;
          absent.erase(issue.id);
          changed = true;
        }
      }
      ++index;
    }
    return changed;
  }

private:

  std::map<std::string, int64_t> since; // conditions present now
  std::map<uint64_t, int64_t> absent;   // open issues whose condition is gone
  uint64_t lastID = 0;

  static void assign(String& target, const String& text)
  {
    target = String(const_cast<uint8_t *>(text.data()), std::min<uint64_t>(text.size(), OperatorIssue::textLimit), Copy::yes);
  }

  static std::string keyOf(OperatorIssue::Kind kind, const String& subject)
  {
    return std::string(1, char(kind)) + std::string(reinterpret_cast<const char *>(subject.data()), subject.size());
  }

  // The oldest resolved issue gives way; open ones never do.
  bool makeRoom(void)
  {
    if (issues.size() < OperatorIssue::maximumIssues) return true;
    for (uint32_t index = 0; index < issues.size(); ++index)
    {
      if (issues[index].resolvedAtMs == 0) continue;
      issues.erase(issues.begin() + index);
      return true;
    }
    return false;
  }
};
