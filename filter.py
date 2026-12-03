import sys
import ipaddress

# the library that was suggested
from scapy.all import IP, ICMP, TCP, rdpcap

DEBUG_PRINTS = False

SUBNET = ipaddress.ip_network("192.168.122.0/24")
LIMITED_BROADCAST = "255.255.255.255"

# followng the format on the guide
def outputResult(resArr, fileName):
    # might as well write it to a file too
    # only if on debug mode tho cuz it's not part of the assignment
    # what if they run it on a machine that doesn't let you make files :sob:
    if DEBUG_PRINTS:
        with open(fileName, "w") as file:
            for num, res in enumerate(resArr):
                currline = f"{num + 1} {res}"
                file.write(currline + "\n")
                # print it out
                print(currline)

            file.close()
    else:
        # does not write to a file, only outputs to terminal
        for num, res in enumerate(resArr):
            currline = f"{num + 1} {res}"
            # print it out
            print(currline)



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

    - using a lot of debug prints, i was able to see that 302 starts as a packet with an icmp layer
    - the rest of the fragments DONT have an icmp layer, but it has proto == 1 at least.
    - therefore, for simplicity, i'll check for proto == 1, but not using the haslayer(icmp)
    - that is needed for smurf attacks though?
"""
def checkifPingOfDeath(packet) -> bool:
    # check if toooo big
    totalOffset = (packet[IP].frag * 8) + packet[IP].len
    if (totalOffset > 65535):
        return True

    # got past that check, so it's an ok packet for this regard
    return False

"""
Notes: Smurf attacks
    - Basically spoofs your ip or broadcast and does the same thing
    - but locally!
"""
def checkifSmurf(packet) -> bool:
    # this one needs to have an icmp layer and be an echo
    if(packet.haslayer(ICMP) and packet[ICMP].type == 8):
        # get the ips
        src_ip = ipaddress.ip_address(packet[IP].src)
        dst_ip = ipaddress.ip_address(packet[IP].dst)

        # check if these match any of our subnet ips

        # 1. directed broadcast to our subnet (192.168.122.255)
        if dst_ip == SUBNET.broadcast_address:
            return True

        # 2. spoofed source inside our subnet sent to a broadcast address
        # (limited broadcast or subnet-style .255 broadcast)
        is_broadcast_dst = (
            str(dst_ip) == "255.255.255.255" or str(dst_ip).endswith(".255")
        )
        if (src_ip in SUBNET) and is_broadcast_dst:
            return True


    # got past all the checks
    return False


def twoPingFiltering(packets_arr) -> list[str]:
    resultsArr = []
    for i, packet in enumerate(packets_arr):
        res = "no"
        # base case: if there isn't an ip, then it automatically passes it
        if not (packet.haslayer(IP)):
            res = "yes"
            resultsArr.append(res)
            continue

        # has an ip layer, therefore:
        # check if this is even of type ICMP or part of an ICMP fragmented packet
        if  (packet[IP].proto != 1):
            res = "yes"
            resultsArr.append(res)
            continue

        # is an ICMP or one of its fragmented packets, 
        # we must check for smurf attacks and pings of death now
        if(checkifPingOfDeath(packet) or checkifSmurf(packet)):
            res = "no"
        else:
            # happy :)
            res = "yes"

        # debug prints
        # if(checkifPingOfDeath(packet)):
        #     res = "ping of death"

        # elif(checkifSmurf(packet)):
        #     res = "smurfed"

        # else:
        #     # is good
        #     res = "cool"

        # if(packet.haslayer(ICMP)):
        #     res += " --> has icmp layer"

        # if(packet.haslayer(ICMP) and packet[ICMP].type == 8):
        #     res += " --> has type 8: echo request"

        # src_ip = ipaddress.ip_address(packet[IP].src)
        # dst_ip = ipaddress.ip_address(packet[IP].dst)
        # res += f'\t ---> {src_ip} | {dst_ip}'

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

Notes:
- https://en.wikipedia.org/wiki/SYN_flood
- i guess we need to keep track of the source ip from outside and how many
  connections it has open, and increment or decrement that
- the moment it surpasses that count of 10 half opens, 
  attempts above 10 should be "no"
- a full connection attempt is:
    1. outside -> inside    -- to attempt to connect (1st half)
    2. inside -> that outside   -- declaring it has been seen and is bueno (2nd half)
"""
def synFloodFiltering(packets_arr) -> list[str]:
    resultsArr = []
    # key: (external IP, internal IP, external port, internal port)
    # turns out that it's EACH ip, so internal and external seperate kinda
    # value: connection state
    connections = {}

    # key: either external or internal key (ip and port)
    # value: count of how many times we've "seen" this
    half_opens = {}

    subnet = ipaddress.ip_network("192.168.122.0/24")

    for packet in packets_arr:
        res = "yes" # must be yes by default for this

        if not packet.haslayer(IP):
            res = "yes" #+ " - non ip"
            resultsArr.append(res)
            continue

        if not packet.haslayer(TCP):
            res = "yes" #+ " - non tcp"
            resultsArr.append(res)
            continue

        ip = packet[IP]
        src_ip = ipaddress.ip_address(ip.src)
        dst_ip = ipaddress.ip_address(ip.dst)

        # Is this packet entering or leaving our subnet?
        incoming_pkt = (src_ip not in subnet) and (dst_ip in subnet)
        outgoing_pkt = (src_ip in subnet) and (dst_ip not in subnet)

        if not incoming_pkt and not outgoing_pkt:
            res = "yes" #+ " - internal tcp"
            resultsArr.append(res)
            continue

        # normalize the connection key so both directions
        # refer to the same connection, as the src and dst switch around
        # depending on which way they are
        # ports also matter in this case
        # https://stackoverflow.com/questions/69923380/python-scapy-tcp-syn-and-tcp-port 
        tcp = packet[TCP]
        src_port = tcp.sport
        dst_port = tcp.dport

        if incoming_pkt:
            key = (str(src_ip), str(dst_ip), src_port, dst_port)

            external_key = (str(src_ip), src_port)
            internal_key = (str(dst_ip), dst_port)
        else:
            key = (str(dst_ip), str(src_ip), dst_port, src_port)

            external_key = (str(dst_ip), dst_port)
            internal_key = (str(src_ip), src_port)

        # now perform checks on this package to see what type of
        # connection it is, an where in the process
        # https://stackoverflow.com/questions/20429674/get-tcp-flags-with-scapy 
        flags = packet[TCP].flags
        FIN = 0x01
        SYN = 0x02
        RST = 0x04
        PSH = 0x08
        ACK = 0x10
        URG = 0x20
        ECE = 0x40
        CWR = 0x80

        resFlags = f"[raw flags: {flags}]"

        # 1. new incoming SYN packet!!
        if (incoming_pkt 
            and (flags & SYN) 
            and not (flags & ACK)):
            # remidner:
            """
                Any attempt to open a new connection between two TCP ports
                while a connection already exists will be completely ignored
                by the application without affecting the current connection.
            """
            # therefore, i guess skip any incoming requests that have been seen
            # with the same key, signifying that a new attempt as come
            resFlags = "SYN"
            
            if ((key in connections) 
                and not (connections[key] == "TERMINATED BY FIN OR RST")):
                resFlags += " [DUPLICATE SYN CONNECTION ATTEMPT]"

            else:
                # count all the half-open connections belonging to both of these IPs.
                if external_key not in half_opens:
                    half_opens[external_key] = 0

                if internal_key not in half_opens:
                    half_opens[internal_key] = 0

                external_half_open = half_opens.get(external_key)
                internal_half_open = half_opens.get(internal_key)
    
                if ((external_half_open >= 10) or (internal_half_open >= 10)):
                    resFlags += f" [MORE THAN 10 HALF OPEN, VAL: [ex: {external_half_open} in: {internal_half_open}]]"
                    res = "no"
                    
                else:
                    resFlags += f" [prev half-opened: [ex: {external_half_open} in: {internal_half_open}]]"
                    connections[key] = "SYN_SENT"
                    half_opens[external_key] += 1
                    half_opens[internal_key] += 1

        # 2. outgoing SYN acknowledgement from local
        elif (outgoing_pkt and (flags & SYN) and (flags & ACK)):
            resFlags = "SYN_ACK"

            if key in connections:
                connections[key] = "SYN_ACK_SENT"

        # 3. incoming ACK packet 
        elif (incoming_pkt and (flags & ACK) and not (flags & SYN)):
            resFlags = "ACK"

            if key in connections:
                if connections[key] == "SYN_ACK_SENT":
                    connections[key] = "ESTABLISHED"

                    # no longer half open! :D
                    half_opens[external_key] -= 1
                    half_opens[internal_key] -= 1

                    # idk if we'd ever get negatives but im scared soooo
                    external_half_open = half_opens.get(external_key)
                    if (external_half_open < 0):
                        half_opens[external_key] = 0

                    
                    internal_half_open = half_opens.get(internal_key)
                    if (internal_half_open < 0):
                        half_opens[internal_key] = 0

        
        # 4. connection termination from RST or FIN
        elif ((flags & RST) or (flags & FIN)):
            if (flags & RST):
                resFlags = "RST"
            elif (flags & FIN):
                resFlags = "FIN"

            # only really care about the connections we have allowed in through syn
            if (key in connections):
                # Only decrement if it was still half-open and 
                # didn't get a chance to establish
                if connections[key] != "ESTABLISHED":
                    half_opens[external_key] -= 1
                    half_opens[internal_key] -= 1

                    # idk if we'd ever get negatives but im scared soooo
                    external_half_open = half_opens.get(external_key)
                    if (external_half_open < 0):
                        half_opens[external_key] = 0

                    
                    internal_half_open = half_opens.get(internal_key)
                    if (internal_half_open < 0):
                        half_opens[internal_key] = 0

                connections[key] = "TERMINATED BY FIN OR RST"

        # debug prints
        # external_half_open = half_opens.get(external_key)
        # internal_half_open = half_opens.get(internal_key)
        # res += f' ---> [{src_ip} | {dst_ip}]\t type: {resFlags}\t connection value:{connections.get(key)}\t key: {key}\t half-opened: [ex: {external_half_open} exkey:{external_key} | in: {internal_half_open} inkey:{internal_key}]'

        resultsArr.append(res)
    return resultsArr
# i got too lazy to seperate this out into its own helper functions
# so much code.......
#endregion

#region Main
if __name__ == "__main__":
    op = sys.argv[1]
    testFile = sys.argv[2]

    if DEBUG_PRINTS: print(f'[Main]: Option: [{op}] testFile: [{testFile}]')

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
    fileName = "atn12-cmpt403-a4-output.txt"
    if(op == "-i"):
        results = InEgressFiltering(packets_arr)

    if(op == "-j"):
        results = twoPingFiltering(packets_arr)

    if(op == "-k"):
            results = synFloodFiltering(packets_arr)

    outputResult(results, fileName)

#endregion