# SPDX-License-Identifier: Apache-2.0

"""On Linux, with the Python SDK dependencies installed, run
python3 conformance/mesh_pingpong.py bazel-bin/examples/mesh_pingpong/mesh_pingpong."""

import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

python_sdk = Path(__file__).resolve().parents[2] / "python"
sys.path[:0] = [str(python_sdk), str(python_sdk / "tests")]
import neuron_hub as sdk
from test_neuron_hub import encode_demo_current_container_parameters


def notice(listener, identity, active=True):
   peer = sdk.Pairing(active, sdk.ServiceRole.CLIENTS, sdk.NO_SHARD_GROUP, sdk.NO_SHARD_GROUP,
                      listener.getsockname()[1], sdk.U128(bytes([identity]) * 16),
                      sdk.U128(socket.inet_pton(socket.AF_INET6, "::1")), "RattleMeshPingPongAdvertiser")
   return sdk.build_message_frame(sdk.ContainerTopic.SUBSCRIPTION_PAIRING, sdk.encode_pairing_payload(peer))


def check(binary, revoke):
   with socket.socket(socket.AF_INET6) as stalled, socket.socket(socket.AF_INET6) as live:
      stalled.bind(("::1", 0))
      stalled.listen(0)
      live.bind(("::1", 0))
      live.listen()
      live.settimeout(5)
      neuron, app = socket.socketpair()
      # Linux admits one connection with a zero backlog. Leave it queued so subsequent SYNs go unanswered.
      with neuron, app, socket.create_connection(stalled.getsockname()[:2], timeout=1), tempfile.TemporaryFile() as params:
         data = bytearray(encode_demo_current_container_parameters())
         struct.pack_into("<i", data, struct.calcsize("<8s16sIIHBi"), app.fileno())
         assert sdk.decode_container_parameters(data).neuron_fd == app.fileno()
         params.write(data)
         params.flush()
         env = dict(os.environ, PRODIGY_PARAMS_FD=str(params.fileno()))
         env.pop("PRODIGY_NEURON_LISTENER_FD", None)
         process = subprocess.Popen([binary], env=env, pass_fds=(app.fileno(), params.fileno()))
         try:
            app.close()
            neuron.settimeout(5)
            ready = sdk.build_runtime_ready_frame()
            assert neuron.recv(len(ready), socket.MSG_WAITALL) == ready
            start = time.monotonic()
            neuron.sendall(notice(stalled, 1))
            time.sleep(0.1)
            neuron.sendall(notice(live, 2))
            if revoke:
               neuron.sendall(notice(stalled, 1, False))
            with live.accept()[0] as peer:
               elapsed = time.monotonic() - start
               assert elapsed < 1.8 if revoke else 1.8 <= elapsed < 4
               peer.settimeout(3)
               with peer.makefile("rb") as reader:
                  for index in range(3):
                     assert reader.readline() == f"ping {index}\n".encode()
                     peer.sendall(f"pong {index}\n".encode())
            neuron.sendall(sdk.build_message_frame(sdk.ContainerTopic.STOP))
            assert process.wait(timeout=5) == 0
         finally:
            if process.poll() is None:
               process.kill()
               process.wait()


if __name__ == "__main__":
   check(sys.argv[1], revoke=False)
   check(sys.argv[1], revoke=True)
