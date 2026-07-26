#!/usr/bin/env python3
"""Optional gRPC nextunnel mock. Requires grpcio + protobuf.

Multi-device: every Route stream binds to a per-device session (keyed by
the MAC learned from msg.src) registered in the SessionManager. Devices
whose policy has accept_nextunnel=false are rejected with
PERMISSION_DENIED once identified.
"""

import concurrent.futures
import os
import queue
import sys
import threading
import time

# Allow generated protobuf modules to import each other as top-level modules.
_proto_dir = os.path.join(os.path.dirname(__file__), "proto")
if _proto_dir not in sys.path:
    sys.path.insert(0, _proto_dir)

try:
    import grpc
    import nextunnel_pb2
    import nextunnel_pb2_grpc
    _GRPC_AVAILABLE = True
except ImportError as exc:  # pragma: no cover - generated code / optional dep
    _GRPC_AVAILABLE = False
    _GRPC_ERROR = str(exc)


def peer_ipv6_from_mac(mac: str) -> str:
    """nextunnel client-ipv6 = fd0a:9b09:1f7:1::/64 + modified EUI-64(MAC)."""
    try:
        b = bytes(int(x, 16) for x in mac.split(":"))
        if len(b) != 6:
            return ""
        eui = bytes([b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]])
        h = eui.hex()
        return "fd0a:9b09:1f7:1:" + ":".join(h[i:i + 4] for i in range(0, 16, 4))
    except Exception:
        return ""


def _log(msg):
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")


def _msg_summary(msg):
    """(type, detail) one-liner for the debug message capture."""
    if msg.ipv6_packet:
        return "ipv6_packet", f"{len(msg.ipv6_packet)}B src={msg.src}"
    if msg.HasField("unreachable"):
        return "unreachable", f"dst={msg.unreachable.dst}"
    if msg.src or msg.mtunnel_gateway_state:
        return "gateway_state", f"src={msg.src} state={msg.mtunnel_gateway_state}"
    return "other", str(msg).replace("\n", " ")[:100]


class NextunnelServicer(nextunnel_pb2_grpc.NextunnelServicer if _GRPC_AVAILABLE else object):
    """Status + dataplane servicer, one session per device MAC."""

    TEACH_INTERVAL = 15.0

    def __init__(self, devices, sessions):
        self.devices = devices      # DeviceManager
        self.sessions = sessions    # SessionManager

    # ------------------------------------------------------- helpers

    def _peer_mac(self, context):
        # Try to extract a MAC from the TLS cert CN if available.
        try:
            cert = context.auth_context().get("x509_common_name")
            if cert:
                return cert[0].decode("utf-8", "replace").lower()
        except Exception:
            pass
        return "unknown"

    @staticmethod
    def _metadata_dict(context):
        md = {}
        try:
            for item in context.invocation_metadata():
                md[item.key] = item.value
        except Exception:
            pass
        return md

    @staticmethod
    def _peer_ip(context):
        """Extract the remote IP from gRPC's ipv4:/ipv6: peer string."""
        try:
            peer = context.peer()
        except Exception:
            return ""
        if peer.startswith("ipv4:"):
            return peer[5:].rsplit(":", 1)[0]
        if peer.startswith("ipv6:"):
            return peer[5:].rsplit(":", 1)[0].strip("[]")
        return ""

    def _check_peer_policy(self, context):
        """Enforce policy when TLS metadata identifies a device."""
        mac = self._peer_mac(context)
        if mac == "unknown":
            return mac
        try:
            from devices import norm_mac
            mac = norm_mac(mac)
        except ValueError:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                          "invalid device MAC")
        if mac == "unknown":
            return mac
        if not self.devices.get_policy(mac)["accept_nextunnel"]:
            _log(f"nextunnel REJECTED by policy: {mac}")
            context.abort(grpc.StatusCode.PERMISSION_DENIED,
                          "nextunnel disabled by mock policy")
        return mac

    # ------------------------------------------------------- RPC streams

    def _route_stream(self, rpc, request_iterator, context):
        """stream-stream handler: pumps inbound in a thread, yields outbound."""
        md = self._metadata_dict(context)
        peer_ip = self._peer_ip(context)
        out_q = queue.Queue()
        stop = threading.Event()
        state = {"mac": self._peer_mac(context), "session": None,
                 "denied": False, "invalid": False}

        def bind(mac):
            """Attach this stream to the device's session (policy-checked)."""
            try:
                from devices import norm_mac
                mac = norm_mac(mac)
            except ValueError:
                state["invalid"] = True
                stop.set()
                return None
            if mac == "unknown":
                return None
            if not self.devices.get_policy(mac)["accept_nextunnel"]:
                state["denied"] = True
                stop.set()
                _log(f"nextunnel {rpc} REJECTED by policy: {mac}")
                return None
            sess = self.sessions.get_or_create(mac, out_q.put)
            sess.rpc = rpc
            sess.metadata = md
            sess.gateway_state = md.get("mtunnel-gateway-state", "")
            self.devices.record_nextunnel_connect(mac, md, ip=peer_ip)
            _log(f"nextunnel {rpc} connected: {mac} metadata={md}")
            return sess

        # Immediate bind when the peer is identified by its cert.
        if state["mac"] != "unknown":
            state["session"] = bind(state["mac"])

        def teach_loop(sess):
            while not stop.wait(self.TEACH_INTERVAL):
                if sess.peer_addr:
                    sess.dp.teach(sess.peer_addr)
        if state["session"] and state["session"].dp:
            sess = state["session"]
            threading.Thread(target=teach_loop, args=(sess,),
                             daemon=True).start()
            if sess.peer_addr:
                sess.dp.teach(sess.peer_addr)

        def pump_in():
            teach_started = state["session"] is not None
            try:
                for msg in request_iterator:
                    sess = state["session"]
                    if sess is None:
                        mac = msg.src or state["mac"]
                        if not mac or mac == "unknown":
                            continue
                        sess = bind(mac)
                        if sess is None:
                            return  # denied (stop set) or bad mac
                        state["session"] = sess
                        state["mac"] = sess.mac
                        if sess.dp and not teach_started:
                            teach_started = True
                            threading.Thread(target=teach_loop, args=(sess,),
                                             daemon=True).start()
                            if sess.peer_addr:
                                sess.dp.teach(sess.peer_addr)
                    sess.messages += 1
                    mtype, mdetail = _msg_summary(msg)
                    sess.log_msg("in", mtype, mdetail)
                    if msg.src:
                        peer = peer_ipv6_from_mac(msg.src)
                        if peer:
                            sess.peer_addr = peer
                    self._record_message(rpc, sess, msg)
                    if sess.dp is not None:
                        sess.dp.handle_message(msg)
            except grpc.RpcError:
                pass
            except Exception as exc:
                sys.stderr.write(f"pump_in error: {exc}\n")
            finally:
                stop.set()

        threading.Thread(target=pump_in, daemon=True).start()
        try:
            while True:
                if state["denied"]:
                    context.abort(grpc.StatusCode.PERMISSION_DENIED,
                                  "nextunnel disabled by mock policy")
                if state["invalid"]:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                                  "invalid device MAC")
                if stop.is_set():
                    break
                try:
                    out_msg = out_q.get(timeout=1.0)
                    sess = state["session"]
                    if sess:
                        mtype, mdetail = _msg_summary(out_msg)
                        sess.log_msg("out", mtype, mdetail)
                    yield out_msg
                except queue.Empty:
                    if not context.is_active():
                        break
        finally:
            stop.set()
            sess = state["session"]
            if sess:
                self.sessions.mark_disconnected(sess.mac)
                self.devices.record_nextunnel_disconnect(sess.mac)
                _log(f"nextunnel {rpc} disconnected: {sess.mac}")

    def _record_message(self, rpc, sess, msg):
        # Packet payloads are not logged individually (too noisy at
        # telemetry rates); dataplane stats carry the counters.
        if msg.HasField("unreachable"):
            _log(f"{rpc} from {sess.mac}: unreachable "
                 f"dst={msg.unreachable.dst}")
        if msg.src and not msg.ipv6_packet and not msg.HasField("unreachable"):
            # Gateway-state notification message (no payload).
            sess.gateway_state = str(msg.mtunnel_gateway_state)
            _log(f"{rpc} from {sess.mac}: "
                 f"mtunnel_gateway_state={msg.mtunnel_gateway_state}")

    def Chat(self, request_iterator, context):
        return self._route_stream("Chat", request_iterator, context)

    def Route(self, request_iterator, context):
        return self._route_stream("Route", request_iterator, context)

    def NewGossipStream(self, request, context):
        mac = self._check_peer_policy(context)
        try:
            while context.is_active():
                # Reply with a minimal empty GossipResp periodically.
                yield nextunnel_pb2.GossipResp(
                    generation=request.generation,
                    epoch=request.epoch,
                    more_available=False,
                )
                time.sleep(30)
        finally:
            _log(f"nextunnel NewGossipStream disconnected: {mac}")

    def Gossip(self, request, context):
        mac = self._check_peer_policy(context)
        try:
            while context.is_active():
                yield nextunnel_pb2.GossipResp(
                    generation=request.generation,
                    epoch=request.epoch,
                    more_available=False,
                )
                time.sleep(30)
        finally:
            _log(f"nextunnel Gossip disconnected: {mac}")


def start_grpc_server(bind, port, devices, sessions, credentials=None):
    if not _GRPC_AVAILABLE:
        sys.stderr.write(
            f"WARNING: grpcio/protobuf unavailable: {_GRPC_ERROR}\n")
        return None

    server = grpc.server(thread_pool=concurrent.futures.ThreadPoolExecutor(max_workers=10))
    nextunnel_pb2_grpc.add_NextunnelServicer_to_server(
        NextunnelServicer(devices, sessions), server)

    if credentials:
        server.add_secure_port(f"{bind}:{port}", credentials)
    else:
        # Insecure only for testing; production mock should use TLS.
        server.add_insecure_port(f"{bind}:{port}")

    server.start()
    sys.stderr.write(f"nextunnel gRPC listening on {bind}:{port}\n")
    return server


def load_tls_credentials(ca_cert, server_cert, server_key):
    if not _GRPC_AVAILABLE:
        return None
    try:
        with open(server_key, "rb") as f:
            private_key = f.read()
        with open(server_cert, "rb") as f:
            certificate_chain = f.read()
        root = open(ca_cert, "rb").read() if ca_cert else None
    except FileNotFoundError as exc:
        raise RuntimeError(f"TLS credential file not found: {exc}")
    return grpc.ssl_server_credentials(
        ((private_key, certificate_chain),),
        root_certificates=root,
        require_client_auth=False,
    )
