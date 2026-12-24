import os, socket, struct, threading

from session_services import encode, decode


def _serve(fd, name):
    s = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)
    os.close(fd)
    s.settimeout(1.0)
    while True:
        try:
            data = s.recv(32768)
        except socket.timeout:
            continue
        except Exception:
            break
        if not data:
            break
        try:
            msg = decode(data)
        except Exception:
            msg = {"op": "bad"}
        # minimal bootstrap ack; real WebKit protocol not implemented yet
        reply = {"code": 0, "op": msg.get("op", "xpc"), "service": name, "ack": 1}
        try:
            s.sendall(encode(reply))
        except Exception:
            break
    try:
        s.close()
    except Exception:
        pass


def start_from_env():
    fd = os.environ.get("LINOSX_XPC_BOOTSTRAP_FD")
    name = os.environ.get("LINOSX_XPC_SERVICE_NAME", "")
    if not fd:
        return None
    try:
        fd = int(fd)
    except Exception:
        return None
    t = threading.Thread(target=_serve, args=(fd, name), daemon=True, name="xpc-bootstrap")
    t.start()
    try:
        os.write(2, ("LINOSX-DBG xpc bootstrap child fd=%s name=%r\n" % (fd, name)).encode())
    except Exception:
        pass
    return t
