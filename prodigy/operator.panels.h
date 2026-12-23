#pragma once

// Panels: pages an application adds to the operator apps. A deployment plan
// names them, the application's own containers serve their files and data, and
// the Brain passes each request on to one of those containers
// (MothershipTopic::panel). Prodigy never reads what a panel sends.

#include <prodigy/types.h>

// MothershipTopic::panel, request and reply.
struct OperatorPanelExchange {
  enum class Action : uint8_t { list = 1, read };
  static constexpr uint32_t currentVersion = 1;
  static constexpr uint32_t failureLimit = 256;
  static constexpr uint32_t maximumPanels = 1024;
  static constexpr uint32_t maximumRequestBytes = ProdigyPanelRequest::maximumTargetBytes + 256;

  struct Panel {
    uint16_t applicationID = 0;
    // The deployment that declares it; a new one may bring new files.
    uint64_t deploymentID = 0;
    String title;
    String path;
  };

  uint32_t version = currentVersion;
  Action action = Action::list;
  // read only, and copied to the reply: replies may come in another order.
  uint32_t sequence = 0;
  uint16_t applicationID = 0;
  uint64_t offset = 0;
  String target;

  bool success = false;
  String failure;
  Vector<Panel> panels;
  // read only: the container's answer, unchanged.
  uint16_t status = 0;
  uint64_t totalBytes = 0;
  String bytes;
};

template <typename S>
static void serialize(S&& serializer, OperatorPanelExchange& exchange)
{
  serializer.value4b(exchange.version);
  serializer.value1b(exchange.action);
  serializer.value4b(exchange.sequence);
  serializer.value2b(exchange.applicationID);
  serializer.value8b(exchange.offset);
  serializer.text1b(exchange.target, ProdigyPanelRequest::maximumTargetBytes);
  serializer.value1b(exchange.success);
  serializer.text1b(exchange.failure, OperatorPanelExchange::failureLimit);
  serializer.container(exchange.panels, OperatorPanelExchange::maximumPanels, [](auto& nested, OperatorPanelExchange::Panel& panel) {
    nested.value2b(panel.applicationID);
    nested.value8b(panel.deploymentID);
    nested.text1b(panel.title, DeploymentPanel::titleLimit);
    nested.text1b(panel.path, DeploymentPanel::pathLimit);
  });
  serializer.value2b(exchange.status);
  serializer.value8b(exchange.totalBytes);
  serializer.text1b(exchange.bytes, ProdigyPanelAnswer::maximumBytes);
}

static inline bool operatorPanelRequestValid(const OperatorPanelExchange& request)
{
  const bool read = request.action == OperatorPanelExchange::Action::read;
  return request.version == OperatorPanelExchange::currentVersion && (read || request.action == OperatorPanelExchange::Action::list) &&
         read == (request.applicationID != 0) && read == ProdigyPanelRequest::targetValid(request.target) &&
         (read || (request.sequence == 0 && request.offset == 0 && request.target.size() == 0)) && !request.success &&
         request.failure.size() == 0 && request.panels.empty() && request.status == 0 && request.totalBytes == 0 && request.bytes.size() == 0;
}
