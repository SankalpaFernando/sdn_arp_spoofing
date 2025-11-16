from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import SingleSwitchTopo
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

def create_network():
    setLogLevel('info')

    topo = SingleSwitchTopo(k=3)
    net = Mininet(topo=topo, controller=None, link=TCLink)

    # Add remote controller
    c0 = net.addController('c0',
                           controller=RemoteController,
                           ip='192.168.1.47',
                           port=6633)

    net.start()

    # Add NAT
    net.addNAT().configDefault()

    # Run app.py in each host
    for host in net.hosts:
        print(f"Starting app.py in {host.name}")
        # host.cmd('python3 myapp.py &')  # Run in background
        host.cmd('python3 observer.py &')  # Run in background

    CLI(net)
    net.stop()

if __name__ == '__main__':
    create_network()
