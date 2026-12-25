#pragma once

// An operator device's side of the management protocol, for the Prodigy apps.
//
// It is Prodigy's own code behind a C interface: the same handshake
// (prodigy/mothership.management.h) and the same message types as the Brain,
// so the apps hold no second copy of either. Every call blocks and is bounded
// by a deadline; use one session from one thread at a time. Answers are JSON.

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProdigyOperatorSession ProdigyOperatorSession;

enum {
  PRODIGY_OPERATOR_DEVICE = 1,    // an enrolled device
  PRODIGY_OPERATOR_ENROLLMENT = 2 // a device claiming an invitation
};

typedef struct ProdigyOperatorPeer {
  uint32_t kind;
  uint8_t cluster[16];
  uint8_t cluster_key[32];
  uint8_t identity[16];    // the device's ID, or the invitation's
  uint8_t secret[32];      // the invitation's; zero for a device
  uint8_t private_key[32]; // this device's X25519 key
  const char *addresses;   // "[v6]:port,v4:port", tried in order
} ProdigyOperatorPeer;

// Both return 1 on success.
int prodigy_operator_generate_key(uint8_t private_key[32], uint8_t public_key[32]);
// The six digits this device and the approving administrator compare.
int prodigy_operator_code(const ProdigyOperatorPeer *peer, uint32_t *code);

// Null when no address answered and authenticated; *failure then says why and
// must be released with prodigy_operator_free.
ProdigyOperatorSession *prodigy_operator_connect(const ProdigyOperatorPeer *peer, char **failure);

// Asks one question and returns {"ok":true,...} or {"ok":false,"failure":"...",
// "lost":bool}. lost means the connection ended or the cluster cannot say how a
// raise ended: the caller closes the session, and an operation may or may not
// have happened. Release the answer with prodigy_operator_free.
//
//   self                                 claim    text=device name
//   report                               issues
//   load                                 budgets
//   metrics  number=application ID       devices
//   raise    text=schema number=change operation=UUID, the same for a retry
//   invite   number=role                 approve  text=ID number=code
//   reject   text=ID                     revoke   text=ID
//   panels
char *prodigy_operator_call(ProdigyOperatorSession *session, const char *question, const char *text, int64_t number,
                            const char *operation);

// Reads all of one file, or answer, of an application's panel. Returns its HTTP
// status and *bytes, or 0 and *failure; release either with
// prodigy_operator_free. *lost is 1 if the connection ended.
int prodigy_operator_read_panel(ProdigyOperatorSession *session, uint16_t application, const char *target, uint8_t **bytes,
                                size_t *length, char **failure, int *lost);

void prodigy_operator_close(ProdigyOperatorSession *session);
void prodigy_operator_free(char *text);

#ifdef __cplusplus
}
#endif
