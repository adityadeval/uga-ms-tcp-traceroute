import argparse
import socket
import time
import threading
from scapy.all import *

class tcp_icmp_traceroute :
    ip_raw_sock = socket.socket()
    icmp_raw_sock = socket.socket()
    tcp_raw_sock = socket.socket()
    packet = IP()/TCP()
    packet_bytes_form = b''
    start_time = time.time()
    end_time = time.time()
    latency_in_ms = time.time()
    icmp_sender_addr = ()
    tcp_sender_addr = ()
    #Local address the TCP raw socket binds to. Set in main from the route to the target.
    src_ip = ''

    data_in_icmp_sock = 0
    data_in_tcp_sock = 0

    #Function to create :
    # 1)IP, TCP and ICMP raw sockets 
    #  (IP for sending the packet, ICMP for receiving the ICMP resp, TCP for receiving response from destination)
    # 2)SYN packet
    def create_rawsocks_synpack(self, dst_ip, hop, dst_port, seq_num, src_port):
        self.ip_raw_sock = socket.socket(family=socket.AF_INET,type=socket.SOCK_RAW,proto=socket.IPPROTO_RAW)

        self.icmp_raw_sock = socket.socket(family=socket.AF_INET,type=socket.SOCK_RAW,proto=socket.IPPROTO_ICMP)
        self.icmp_raw_sock.settimeout(5)

        self.tcp_raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.tcp_raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, hop)
        self.tcp_raw_sock.bind((self.src_ip,src_port))
        self.tcp_raw_sock.settimeout(5)

        self.packet = IP(dst=dst_ip,ttl=hop)/TCP(sport=src_port,dport=dst_port,flags="S", seq=seq_num)
        self.packet_bytes_form = bytes(self.packet)

    #Function for sending out the SYN packet
    def send_pack(self, dst_ip, dst_port):
        self.start_time = time.time()
        self.ip_raw_sock.sendto(self.packet_bytes_form, (dst_ip, dst_port))

    #Function for receiving the ICMP response in case TTL expires and destination isn't reached
    def get_icmp_resp(self) :
        try:
            addr = ()
            icmp_flag = 0
            while(icmp_flag == 0):
                resp, addr = self.icmp_raw_sock.recvfrom(1024)
                if addr != () :
                    self.end_time = time.time()
                    icmp_part = IP(resp)
                    code = icmp_part['ICMP'].code
                    type = icmp_part['ICMP'].type

                    #Below line checks if the ICMP response received is relevant for our project or is just noise
                    if type == 11 and code == 0 :
                        #Flag to break out of the while loop and stop looking for more ICMP responses 
                        icmp_flag = 1 
                        self.data_in_icmp_sock = 1
                        self.icmp_sender_addr = addr[0]
                        self.latency_in_ms = round((self.end_time - self.start_time)*1000, 2)
                        break

        except socket.timeout:
                self.data_in_icmp_sock = 0
                pass

        finally:
            self.icmp_raw_sock.close()

    #Function for receiving the TCP SYN ACK response from destination if it's reached
    def get_tcp_resp(self, dst_ip) :
        try:
            addr = ()
            resp, addr = self.tcp_raw_sock.recvfrom(1024)

            if addr != ():
                self.end_time = time.time()
                if addr[0] == dst_ip:
                    #Below flag signifies destination is reached. 
                    #Helps to break out of the for loop which increments TTL and sends out packets.
                    self.data_in_tcp_sock = 1
                    self.tcp_sender_addr = addr[0]
                    self.latency_in_ms = round((self.end_time - self.start_time)*1000, 2)
      
        except socket.timeout:
            self.data_in_tcp_sock = 0
            
        finally:
            self.tcp_raw_sock.close()
           
    def ret_sender_addr_latency(self):
        return self.icmp_sender_addr, self.tcp_sender_addr, self.latency_in_ms

    def reset_values(self):
        self.latency_in_ms = None
        self.icmp_sender_addr = None
        self.tcp_sender_addr = None

    def print_hop_data(self, sender_addr, latency, prev_hop_addr) :
        if sender_addr == None :
            print("*", end=' ', flush=True)
        else :
            if not prev_hop_addr == sender_addr:
                try:
                    print_sender, _, _ = socket.gethostbyaddr(sender_addr)
                except:
                    print_sender = sender_addr
                print(f"{print_sender} ({sender_addr}) {latency} ms",end=' ', flush=True)
            else:
                print(f"{latency} ms", end=' ', flush=True)
            

if(__name__ == "__main__" ):

    ti_obj = tcp_icmp_traceroute()
    parser = argparse.ArgumentParser(description='A traceroute like program which uses TCP Syn Packets')
    parser.add_argument('-m', dest='MAX_HOPS', help='Maximum hops', required = False, default = 30, type = int)
    parser.add_argument('-p', dest='DST_PORT', help='TCP destination port', required = False, default = 80, type = int)
    parser.add_argument('-t', dest='TARGET', help='Target domain or IP', required = True)
    args = parser.parse_args()

    max_hops = args.MAX_HOPS
    dst_port = args.DST_PORT
    dst = args.TARGET
    dst_ip = socket.gethostbyname(dst)

    #Find the local address this machine uses to reach the target.
    route_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    route_sock.connect((dst_ip, 80))
    ti_obj.src_ip = route_sock.getsockname()[0]
    route_sock.close()

    seq_num = 4228388470
    src_port = 6792
    print (f"traceroute to {dst} ({dst_ip}), {max_hops} hops max, TCP SYN to port {dst_port}")

    for hop in range(1, max_hops+1) :
        
        prev_hop_addr = None
        print(f"{hop}", end=' ', flush=True)
        for probe in range(1,4):
            seq_num += 45678
            src_port += 20
            ti_obj.create_rawsocks_synpack(dst_ip, hop, dst_port, seq_num, src_port)
            #Using multi-threaded approach to read from ICMP and TCP raw sockets parallely
            threads = [threading.Thread(target=ti_obj.get_icmp_resp),threading.Thread(target=ti_obj.get_tcp_resp, args=(dst_ip,))]
            ti_obj.send_pack(dst_ip, dst_port)
            
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            icmp_sender_addr, tcp_sender_addr, latency = ti_obj.ret_sender_addr_latency()
            ti_obj.reset_values()

            if icmp_sender_addr != None :
                ti_obj.print_hop_data(icmp_sender_addr, latency, prev_hop_addr)
                prev_hop_addr = icmp_sender_addr
            elif tcp_sender_addr != None :
                ti_obj.print_hop_data(tcp_sender_addr, latency, prev_hop_addr)
                prev_hop_addr = tcp_sender_addr
            else :
                ti_obj.print_hop_data(None, None, prev_hop_addr)
                prev_hop_addr = None
        print()
            
        if ti_obj.data_in_tcp_sock == 1 :
            break
