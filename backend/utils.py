from ipaddress import ip_address, ip_network

PRIVATE_NETS = [
    ip_network('10.0.0.0/8'),
    ip_network('172.16.0.0/12'),
    ip_network('192.168.0.0/16'),
    ip_network('127.0.0.0/8'),
    ip_network('169.254.0.0/16'),  # link-local
    ip_network('::1/128'),         # IPv6 loopback
    ip_network('fc00::/7'),        # Unique local IPv6
    ip_network('fe80::/10'),       # IPv6 link-local
]

def is_private_ip(ip: str) -> bool:
    try:
        ip_obj = ip_address(ip)
        return any(ip_obj in net for net in PRIVATE_NETS)
    except Exception:
        return False
