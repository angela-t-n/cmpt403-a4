import sys
import ipaddress

# the library that was suggested
from scapy.all import IP, ICMP, TCP, rdpcap

DEBUG_PRINTS = True

SUBNET = ipaddress.ip_network("192.168.122.0/24")
SUBNET_BROADCAST = str(SUBNET.broadcast_address)  # "192.168.122.255"
LIMITED_BROADCAST = "255.255.255.255"

# followng the format on the guide
def outputResult(resArr, fileName):
    # might as well write it to a file too
    with open(fileName, "w") as file:
        for num, res in enumerate(resArr):
            currline = f"{num} {res}"
            file.write(currline + "\n")
            # print it out
            print(currline)

        file.close()



#region i in/egress filtering
"""
an in/egress packet filter that filters out all packets with source and/or des-
tination IPs that do not make sense based on your firewall’s location. 

    For this question, your firewall expects to only see incoming packets from outside 
    network to the subnet and outgoing packets from the subnet to the outside network.
    Other packets are attack packets.
"""
"""
Notes:
    ingress is when the src ip is from outside, and dst ip is to the subnet
    egress is when the src ip is from subnet, and dst ip is outside

    src and dst ip as subnet means local
    src ip and dist ip as both external means it's probably transiting or random idk
"""
def InEgressFiltering(packets_arr) -> list[str]:
    resultsArr = []
    for i, packet in enumerate(packets_arr):
        res = "no"

        # base case: if there isn't an ip, then it automatically passes it
        if not (packet.haslayer(IP)):
            res = "yes"

        else:
            # Has an IP layer
            # extract the src ip and dest ip
            curr_ips = packet[IP]
            
            src_ip_addr = ipaddress.ip_address(packet[IP].src)
            dst_ip_addr = ipaddress.ip_address(packet[IP].dst)

            # check if one of the ips are part of the subnet addresses
            # also make sure they're BOTH not within the subnet
            if (((src_ip_addr in SUBNET) or (dst_ip_addr in SUBNET))
                and ((src_ip_addr in SUBNET) != (dst_ip_addr in SUBNET))):
                res = "yes"

            #for debuging
            # res += f'\t ---> {src_ip_addr} | {dst_ip_addr} | {SUBNET}'
            resultsArr.append(res)

    return resultsArr
#endregion



#region j two-ping
"""
a packet filter that filters out both pings of death and smurf attacks targeting
hosts in your subnet. Both of these are pings, more formally known as ICMP echo 
packets. 

    1. To prevent pings of death, study the slides and implement a filter that would 
    cause a buffer overflow described in the slides. 

    2. To prevent smurf attacks, drop the ping packets sent to the network broadcast 
    address that would cause a host in your subnet to be flooded.

    Hints: ===
    - An ICMP echo is defined on RFC 792 page 13. It is not the same as an echo
    reply.
    - There is a protocol field in the IP header that indicates whether or not the
    packet is an ICMP message.
    - You may assume that the IP length field is always correct.
    - Only pings should be dropped in this question.
    - Use a conservative strategy, meaning that only drop the packet that can cause
    harm. For example, if an attack requires a set of packets, only drop the packet
    that triggers the attack.
    - Only attacks targeting hosts in your subnet should be dropped. Ignore other
    packets.
  
Notes: Ping of Death
    - https://security.stackexchange.com/questions/197705/how-to-identify-a-ping-of-death-attack-by-analyzing-its-packet-in-wireshark
    - Pretty much filter for ICMP echo requests and check if it's abnormally large
    - " It should be noted that a PoD packet is the maximum size of 65,535 bytes. "
    - there's also a fragment offse x 8 https://en.wikipedia.org/wiki/IP_fragmentation_attack
    - https://www.geeksforgeeks.org/computer-networks/introduction-and-ipv4-datagram-header/ 
    - "Total Length: Length of header + Data (16 bits), which has a minimum value 20 bytes and the maximum is 65,535 bytes."
    - "Fragment Offset: Represents the number of Data Bytes ahead of the particular fragment in the particular Datagram. 
    Specified in terms of number of 8 bytes, which has the maximum value of 65,528 bytes."

    - These can also be fragmented packages (something i recall learning from CMPT 371), so i guess we needa
    rebuild these packages too and check their size? or idk, i also recall something like it states what 
    - i guess check the fragment offset + the total length of the packet 

    - https://toastersecurity.blogspot.com/2015/12/dos-101-ping-of-death.html following that stack overflow article
"""
def checkPingOfDeath(packet):
    # check if toooo big
    totalOffset = (packet[IP].frag * 8) + packet[IP].len
    if (totalOffset > 65535):
        return False

    # got past that check, so it's an ok packet for this regard
    return True

"""
Notes: Smurf attacks
    - Basically spoofs 
"""

def twoPingFiltering(packets_arr) -> list[str]:
    resultsArr = []
    for i, packet in enumerate(packets_arr):
        res = "no"
        # base case: if there isn't an ip, then it automatically passes it
        if not (packet.haslayer(IP)):
            res = "yes"

        else:
            # has an ip layer, therefore:
            # check if this is even of type ICMP
            if (packet[IP].proto != 1):
                # not an ICMP, just let it through
                res = "yes"
            else:
                # is an ICMP, we must check
                res = "ICMP"

        # append at the end
        resultsArr.append(res)
        
    return resultsArr

#endregion




#region k syn floods
"""
a packet filter that filters out SYN floods. 
Specifically, if a host in your subnet receives a large number of SYN packets 
from outside IPs attempting to half-open more than 10 connections, then filter 
out all further SYN packets until the total number of half-open connections 
is reduced below 10. 

A count should be maintained, such that an outside IP can reach 10 half-open 
connections, go below 10 half-open connections, but never go above 10. TCP SYNs as 
well as other TCP packets relevant to this part are described in RFC 793.

Hints: ===
- Once the SYN-ACK has been ACK’d, the connection is fully open, not half-
  open. Fully open connections should not count towards the limit of 10 half-open
  connections.
- A connection, whether half-open or fully open, can be killed by a RST or a FIN
  from either side. You should take both into account.
- Only one TCP connection, whether half-open or fully open, can exist at a time
  between two TCP ports. Any attempt to open a new connection between two
  TCP ports while a connection already exists will be completely ignored by the
  application without affecting the current connection.
- You need to allow multiple IPs to maintain up to 10 half-open connections each
  — they do not interfere with each other.
"""
#endregion

#region Main
if __name__ == "__main__":
    op = sys.argv[1]
    testFile = sys.argv[2]

    print(f'[Main]: Option: [{op}] testFile: [{testFile}]')

    # Base case: not an option
    if ((op != "-i") and (op != "-j") and (op != "-k")):
        if(DEBUG_PRINTS):
            print(f"[Main]: Option not recognized. Please type either:")
            print("-i for egress")
            print("-j for two-ping")
            print("-k for syn floods")
        sys.exit(-1)


    # all is well, read the packets
    # https://scapy.readthedocs.io/en/latest/usage.html#reading-pcap-files
    packets_arr = rdpcap(testFile)
    print(packets_arr)

    results = []
    fileName = "temp.txt"
    if(op == "-i"):
        results = InEgressFiltering(packets_arr)

    if(op == "-j"):
            results = InEgressFiltering(packets_arr)

    outputResult(results, fileName)

#endregion