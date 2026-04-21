import socket

def check_open_ports(ip, ports):
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except Exception as e:
            continue
    return open_ports


# Example usage
#target_ip = '192.168.1.1'
#ports_to_check = [22, 80, 443]
#open_ports = check_open_ports(target_ip, ports_to_check)

#print(f"Open ports on {target_ip}: {open_ports}")
