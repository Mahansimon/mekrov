import importlib.util
import pathlib
import unittest
spec=importlib.util.spec_from_file_location("lab",pathlib.Path(__file__).with_name("start-ethernet-lab.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class TestLab(unittest.TestCase):
    def setUp(self):
        self.route=[dict(dev="eth0",prefsrc="192.0.2.1",gateway="192.0.2.254")]
        self.neigh=[dict(dev="eth0",dst="192.0.2.254",lladdr="02:00:00:00:00:01",state=["STALE"])]
        self.config=dict(role="client",mode="tcp",noisePublic="test",endpoints=[dict(transport="mekrov-tcp",address="192.0.2.2:9010")])
    def test_route(self):
        self.assertEqual(m.route_info("192.0.2.2",self.route,self.neigh),("eth0","192.0.2.1","02:00:00:00:00:01"))
    def test_unknown_neighbor(self):
        with self.assertRaises(ValueError): m.route_info("192.0.2.2",self.route,[])
    def test_bad_route(self):
        with self.assertRaises(ValueError): m.route_info("192.0.2.2",[dict(dev="lo",prefsrc="192.0.2.1")],[])
    def test_original_config_unchanged(self):
        out=m.copy_config(self.config,"192.0.2.2","192.0.2.1")
        self.assertEqual(out["packetCarrier"],"raw-ethernet-lab")
        self.assertNotIn("packetCarrier",self.config)
    def test_wrong_peer(self):
        with self.assertRaises(ValueError): m.copy_config(self.config,"192.0.2.3","192.0.2.1")
    def test_wrong_mode(self):
        with self.assertRaises(ValueError): m.copy_config(dict(self.config,mode="udp"),"192.0.2.2","192.0.2.1")
    def test_server(self):
        c=dict(self.config,role="server",endpoints=[dict(transport="mekrov-tcp",address="192.0.2.1:9010")])
        self.assertEqual(m.copy_config(c,"192.0.2.2","192.0.2.1")["listenHost"],"192.0.2.1")
if __name__=="__main__": unittest.main()
