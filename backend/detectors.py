import os
import time
import threading
import psutil
from psutil import AccessDenied, NoSuchProcess, ZombieProcess

from .utils import is_private_ip

# Optional scapy imports guarded to avoid crash when unavailable
try:
    from scapy.all import sniff, DNS, DNSQR
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


class ConnectionMonitor(threading.Thread):
    def __init__(self, publish, poll_seconds: int = 3):
        super().__init__(daemon=True)
        self.publish = publish
        self.poll_seconds = poll_seconds
        self._seen = set()
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.is_set():
            try:
                try:
                    # macOS can raise AccessDenied here for some PIDs
                    conns = psutil.net_connections(kind="inet")
                except AccessDenied as e:
                    # Skip quietly if we can't inspect some sockets
                    time.sleep(self.poll_seconds)
                    continue

                for c in conns:
                    if not c.raddr:
                        continue  # local only
                    laddr = f"{getattr(c.laddr, 'ip', c.laddr[0])}:{getattr(c.laddr, 'port', c.laddr[1])}"
                    r_ip = getattr(c.raddr, 'ip', c.raddr[0])
                    r_port = getattr(c.raddr, 'port', c.raddr[1])

                    if is_private_ip(r_ip):
                        continue  # ignore private LAN traffic

                    pid = c.pid or 0
                    key = (laddr, r_ip, r_port, pid)
                    if key in self._seen:
                        continue
                    self._seen.add(key)

                    proc_name = "unknown"
                    if pid:
                        try:
                            proc = psutil.Process(pid)
                            proc_name = proc.name()
                        except (NoSuchProcess, AccessDenied, ZombieProcess):
                            pass
                        except Exception:
                            pass

                    anomaly = None
                    if r_port not in (80, 443, 53):
                        anomaly = "uncommon_port"

                    event = {
                        "type": "new_connection",
                        "process": proc_name,
                        "pid": pid,
                        "laddr": laddr,
                        "raddr": f"{r_ip}:{r_port}",
                        "anomaly": anomaly,
                        "ts": time.time(),
                    }
                    self.publish(event)

            except Exception as e:
                # Log once per loop, but keep running
                self.publish({
                    "type": "error",
                    "component": "ConnectionMonitor",
                    "error": str(e),
                    "ts": time.time()
                })
            time.sleep(self.poll_seconds)


class DNSniffer(threading.Thread):
    def __init__(self, publish, interface: str = "en0"):
        super().__init__(daemon=True)
        self.publish = publish
        self.interface = interface
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        if not SCAPY_AVAILABLE:
            self.publish({"type": "info", "component": "DNSniffer", "msg": "Scapy not available; DNS sniff disabled."})
            return
        try:
            def handle(pkt):
                if self._stop.is_set():
                    return True  # stop filter
                try:
                    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                        qname = pkt[DNSQR].qname.decode(errors='ignore').rstrip('.')
                        self.publish({
                            "type": "dns_query",
                            "qname": qname,
                            "ts": time.time(),
                        })
                except Exception as e:
                    self.publish({"type": "error", "component": "DNSniffer", "error": str(e), "ts": time.time()})
            sniff(filter="udp port 53", prn=handle, store=False, iface=self.interface, stop_filter=lambda p: self._stop.is_set())
        except PermissionError as e:
            self.publish({"type": "info", "component": "DNSniffer", "msg": f"Permission denied ({e}); run with sudo -E to enable DNS sniffing.", "ts": time.time()})
        except Exception as e:
            self.publish({"type": "info", "component": "DNSniffer", "msg": f"DNS sniff disabled: {e}", "ts": time.time()})
