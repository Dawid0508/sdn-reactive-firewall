#!/usr/bin/env python3
"""Topologia docelowa: trzy hosty użytkowe, host z IDS-em i jeden przełącznik.

Najpierw kontroler, potem topologia:

    FW_MODE=rate ryu-manager --ofp-tcp-listen-port 6653 reactive_firewall.py
    sudo python3 topology.py

albo przez Mininet CLI:

    sudo mn --custom topology.py --topo sdntopo --mac \
            --controller=remote,ip=127.0.0.1,port=6653

Uwaga: wariant z `mn --custom` nie ustawia portu lustrzanego - robi to
dopiero setup_mirror() wywoływane przy uruchomieniu tego pliku wprost.
"""

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo

# Port przełącznika, na który kopiowany jest cały ruch.
IDS_SWITCH_PORT = 4


class SDNTopo(Topo):
    def build(self):
        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        h3 = self.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
        ids = self.addHost("ids", ip="10.0.0.4/24", mac="00:00:00:00:00:04")

        # secure: bez kontrolera nie przechodzi w autonomiczny learning switch;
        # juz zainstalowane reguly moga pozostac do ich wygasniecia.
        s1 = self.addSwitch("s1", protocols="OpenFlow13", failMode="secure", dpid="0000000000000001")

        self.addLink(h1, s1, port2=1)
        self.addLink(h2, s1, port2=2)
        self.addLink(h3, s1, port2=3)
        self.addLink(ids, s1, port2=IDS_SWITCH_PORT)


def setup_mirror(net):
    """Kopiuje cały ruch przełącznika na port, na którym nasłuchuje IDS.

    Rozwiązanie z pracy Manso i in.: Snort analizuje kopię ruchu i
    pozostaje poza ścieżką pakietów produkcyjnych.
    """
    s1 = net.get("s1")
    iface = "s1-eth%d" % IDS_SWITCH_PORT

    s1.cmd(
        "ovs-vsctl -- set Bridge s1 mirrors=@m "
        "-- --id=@p get Port %s "
        "-- --id=@m create Mirror name=ids_mirror "
        "select_all=true output_port=@p" % iface
    )

    if "ids_mirror" in s1.cmd("ovs-vsctl list Mirror ids_mirror"):
        info("*** Mirror aktywny, kopia ruchu na %s\n" % iface)
    else:
        info("*** BLAD: nie udalo sie ustawic mirrora\n")


topos = {"sdntopo": lambda: SDNTopo()}


if __name__ == "__main__":
    setLogLevel("info")
    net = Mininet(
        topo=SDNTopo(),
        switch=OVSSwitch,
        controller=RemoteController("c0", ip="127.0.0.1", port=6653),
        autoSetMacs=False,
    )
    try:
        net.start()
        setup_mirror(net)
        info(
            "\n*** h1 atakujacy, h2 ofiara, h3 klient, ids Snort\n"
            "*** Reguly:  sh ovs-ofctl -O OpenFlow13 dump-flows s1\n\n"
        )
        CLI(net)
    finally:
        net.stop()
