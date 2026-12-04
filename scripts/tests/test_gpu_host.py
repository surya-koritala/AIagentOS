import datetime
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import gpu_host  # noqa: E402

KEY_MATERIAL = "-----BEGIN OPENSSH PRIVATE KEY-----\nstub-private-key-material\n-----END OPENSSH PRIVATE KEY-----\n"
LAUNCH = datetime.datetime(2026, 12, 4, 10, 0, tzinfo=datetime.timezone.utc)
NOW = LAUNCH + datetime.timedelta(hours=2)


class StubWaiter:
    def __init__(self, calls, name):
        self.calls = calls
        self.name = name

    def wait(self, **kwargs):
        self.calls.append(("wait:" + self.name, kwargs))


class StubEc2:
    """In-memory EC2 with just the operations the script uses."""

    def __init__(self, calls):
        self.calls = calls
        self.instances = {}
        self.groups = {}
        self.keys = {}
        self.fail_run_instances = False

    def _record(self, name, kwargs):
        self.calls.append((name, kwargs))

    def describe_instances(self, **kwargs):
        self._record("describe_instances", kwargs)
        instances = list(self.instances.values())
        if "InstanceIds" in kwargs:
            instances = [i for i in instances if i["InstanceId"] in kwargs["InstanceIds"]]
        for item in kwargs.get("Filters", []):
            if item["Name"] == "instance-state-name":
                instances = [i for i in instances if i["State"]["Name"] in item["Values"]]
            if item["Name"] == "tag:" + gpu_host.TAG_KEY:
                instances = [i for i in instances if i["Tagged"]]
        return {"Reservations": [{"Instances": instances}] if instances else []}

    def describe_vpcs(self, **kwargs):
        self._record("describe_vpcs", kwargs)
        return {"Vpcs": [{"VpcId": "vpc-default"}]}

    def create_key_pair(self, **kwargs):
        self._record("create_key_pair", kwargs)
        self.keys["key-1"] = {"KeyPairId": "key-1", "KeyName": kwargs["KeyName"]}
        return {"KeyPairId": "key-1", "KeyMaterial": KEY_MATERIAL}

    def create_security_group(self, **kwargs):
        self._record("create_security_group", kwargs)
        self.groups["sg-1"] = {"GroupId": "sg-1", "Rules": []}
        return {"GroupId": "sg-1"}

    def authorize_security_group_ingress(self, **kwargs):
        self._record("authorize_security_group_ingress", kwargs)
        self.groups[kwargs["GroupId"]]["Rules"].extend(kwargs["IpPermissions"])
        return {}

    def run_instances(self, **kwargs):
        self._record("run_instances", kwargs)
        if self.fail_run_instances:
            raise RuntimeError("InsufficientInstanceCapacity")
        tagged = any(
            tag["Key"] == gpu_host.TAG_KEY
            for spec in kwargs["TagSpecifications"]
            if spec["ResourceType"] == "instance"
            for tag in spec["Tags"]
        )
        instance = {
            "InstanceId": "i-123",
            "InstanceType": kwargs["InstanceType"],
            "State": {"Name": "running"},
            "PublicIpAddress": "198.51.100.20",
            "LaunchTime": LAUNCH,
            "Tagged": tagged,
        }
        self.instances["i-123"] = instance
        return {"Instances": [instance]}

    def terminate_instances(self, **kwargs):
        self._record("terminate_instances", kwargs)
        for instance_id in kwargs["InstanceIds"]:
            self.instances[instance_id]["State"] = {"Name": "terminated"}
        return {}

    def describe_security_groups(self, **kwargs):
        self._record("describe_security_groups", kwargs)
        return {"SecurityGroups": list(self.groups.values())}

    def delete_security_group(self, **kwargs):
        self._record("delete_security_group", kwargs)
        del self.groups[kwargs["GroupId"]]
        return {}

    def describe_key_pairs(self, **kwargs):
        self._record("describe_key_pairs", kwargs)
        return {"KeyPairs": list(self.keys.values())}

    def delete_key_pair(self, **kwargs):
        self._record("delete_key_pair", kwargs)
        del self.keys[kwargs["KeyPairId"]]
        return {}

    def get_waiter(self, name):
        return StubWaiter(self.calls, name)


class StubSsm:
    def __init__(self, calls):
        self.calls = calls

    def get_parameter(self, **kwargs):
        self.calls.append(("get_parameter", kwargs))
        return {"Parameter": {"Value": "ami-0abc"}}


class Completed:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


class GpuHostTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.key_path = self.root / "keys" / "rig.pem"
        self.state_path = self.root / "state.json"
        self.calls = []
        self.ec2 = StubEc2(self.calls)
        self.ssm = StubSsm(self.calls)
        self.lines = []
        self.factory_calls = []

    def tearDown(self):
        self.temporary.cleanup()

    def factory(self, service):
        self.factory_calls.append(service)
        return {"ec2": self.ec2, "ssm": self.ssm}[service]

    def run_cli(self, *argv, **effects):
        effects.setdefault("fetch", lambda url: "52.95.110.7\n")
        effects.setdefault("now", lambda: NOW)
        effects.setdefault("sleep", lambda seconds: None)
        return gpu_host.main(
            [argv[0], "--state-file", str(self.state_path), "--key-path", str(self.key_path)]
            + list(argv[1:]),
            client_factory=self.factory,
            out=self.lines.append,
            **effects,
        )

    def call(self, name):
        matches = [kwargs for called, kwargs in self.calls if called == name]
        self.assertEqual(len(matches), 1, "expected exactly one {} call".format(name))
        return matches[0]

    def output(self):
        return "\n".join(self.lines)

    # -- up ---------------------------------------------------------------

    def test_up_launches_with_ssh_from_one_address_and_forced_termination(self):
        self.assertEqual(self.run_cli("up", "--region", "us-east-1"), 0)

        rule = self.call("authorize_security_group_ingress")["IpPermissions"]
        self.assertEqual(len(rule), 1)
        self.assertEqual((rule[0]["IpProtocol"], rule[0]["FromPort"], rule[0]["ToPort"]), ("tcp", 22, 22))
        self.assertEqual([r["CidrIp"] for r in rule[0]["IpRanges"]], ["52.95.110.7/32"])
        self.assertNotIn("Ipv6Ranges", rule[0])

        launch = self.call("run_instances")
        self.assertEqual(launch["InstanceInitiatedShutdownBehavior"], "terminate")
        self.assertEqual(launch["InstanceType"], "g5.xlarge")
        self.assertEqual(launch["ImageId"], "ami-0abc")
        self.assertEqual((launch["MinCount"], launch["MaxCount"]), (1, 1))
        self.assertEqual(launch["SecurityGroupIds"], ["sg-1"])
        volume = launch["BlockDeviceMappings"][0]["Ebs"]
        self.assertEqual((volume["VolumeSize"], volume["VolumeType"]), (100, "gp3"))
        self.assertTrue(volume["DeleteOnTermination"])
        self.assertEqual(launch["MetadataOptions"]["HttpTokens"], "required")

        user_data = launch["UserData"].splitlines()
        commands = [line for line in user_data if line and not line.startswith("#")]
        self.assertTrue(commands[0].startswith("shutdown -h +120 "), commands[0])
        text = launch["UserData"]
        self.assertIn("curl -LsSf https://getglyd.com/install.sh | GLYD_NO_SERVICE=1 sh", text)
        self.assertIn("glyd serve Qwen/Qwen3.5-9B --host 127.0.0.1 --port 8000", text)
        self.assertNotIn("0.0.0.0", text)

        for name in ("create_key_pair", "create_security_group", "run_instances"):
            for spec in self.call(name)["TagSpecifications"]:
                self.assertIn({"Key": gpu_host.TAG_KEY, "Value": "1"}, spec["Tags"], name)
        self.assertEqual(
            self.call("get_parameter")["Name"], gpu_host.DEFAULT_AMI_SSM_PARAMETER
        )

        self.assertEqual(stat.S_IMODE(os.stat(self.key_path).st_mode), 0o600)
        self.assertEqual(self.key_path.read_text(), KEY_MATERIAL)
        state_text = self.state_path.read_text()
        state = json.loads(state_text)
        self.assertEqual(state["instance_id"], "i-123")
        self.assertEqual(state["public_ip"], "198.51.100.20")
        self.assertEqual(state["ssh_cidr"], "52.95.110.7/32")
        self.assertNotIn("stub-private-key-material", state_text)
        self.assertNotIn("stub-private-key-material", self.output())

    def test_shutdown_timer_and_terminate_on_shutdown_hold_for_every_option(self):
        self.assertEqual(
            self.run_cli(
                "up",
                "--max-minutes", "45",
                "--instance-type", "g6.xlarge",
                "--model", "google/gemma-4-12B-it:wren",
                "--ami-id", "ami-custom",
                "--ssh-cidr", "192.0.2.44/32",
                "--port", "8238",
                "--volume-gb", "200",
            ),
            0,
        )
        launch = self.call("run_instances")
        self.assertEqual(launch["InstanceInitiatedShutdownBehavior"], "terminate")
        commands = [l for l in launch["UserData"].splitlines() if l and not l.startswith("#")]
        self.assertTrue(commands[0].startswith("shutdown -h +45 "))
        self.assertIn("serve google/gemma-4-12B-it:wren --host 127.0.0.1 --port 8238", launch["UserData"])
        self.assertEqual(launch["ImageId"], "ami-custom")
        self.assertEqual(
            self.call("authorize_security_group_ingress")["IpPermissions"][0]["IpRanges"][0]["CidrIp"],
            "192.0.2.44/32",
        )
        self.assertFalse([c for c in self.calls if c[0] == "get_parameter"])

        for minutes in (1, 120, 600):
            lines = gpu_host.build_user_data("org/model", minutes, 8000).splitlines()
            self.assertEqual(lines[0], "#!/bin/bash")
            first = [l for l in lines if l and not l.startswith("#")][0]
            self.assertTrue(first.startswith("shutdown -h +{} ".format(minutes)))
        with self.assertRaises(gpu_host.GpuHostError):
            gpu_host.build_user_data("org/model", 0, 8000)
        with self.assertRaises(gpu_host.GpuHostError):
            gpu_host.build_user_data("org/model; rm -rf /", 120, 8000)

    def test_ssh_rule_is_always_a_single_address(self):
        self.assertEqual(gpu_host.ssh_cidr(" 52.95.110.7\n"), "52.95.110.7/32")
        for bad in ("not-an-ip", "10.0.0.5", "127.0.0.1", "0.0.0.0", "2001:db8::1"):
            with self.assertRaises(gpu_host.GpuHostError, msg=bad):
                gpu_host.ssh_cidr(bad)
        for wide in ("0.0.0.0/0", "203.0.113.0/24"):
            self.calls.clear()
            self.assertEqual(self.run_cli("up", "--ssh-cidr", wide), 2, wide)
            self.assertFalse([c for c in self.calls if c[0] == "run_instances"], wide)

    def test_second_up_is_refused(self):
        self.assertEqual(self.run_cli("up"), 0)
        self.calls.clear()
        self.lines.clear()
        self.assertEqual(self.run_cli("up"), 2)
        self.assertIn("refusing to launch", self.output())
        self.assertIn("i-123", self.output())
        self.assertEqual([name for name, _ in self.calls], ["describe_instances"])

    def test_failed_launch_removes_the_key_pair_and_security_group(self):
        self.ec2.fail_run_instances = True
        with self.assertRaises(RuntimeError):
            self.run_cli("up")
        self.assertEqual(self.ec2.groups, {})
        self.assertEqual(self.ec2.keys, {})
        self.assertFalse(self.key_path.exists())
        self.assertFalse(self.state_path.exists())

    # -- dry run ----------------------------------------------------------

    def test_dry_run_makes_no_calls_for_any_subcommand(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("a dry run must not have side effects")

        for argv in (
            ["up", "--dry-run"],
            ["status", "--dry-run", "--probe"],
            ["down", "--dry-run"],
            ["run-rig", "--dry-run", "--", "--only", "chat-plain"],
        ):
            self.lines.clear()
            code = self.run_cli(
                *argv, fetch=forbidden, run=forbidden, popen=forbidden, sleep=forbidden
            )
            self.assertEqual(code, 0, argv)
            self.assertEqual(self.factory_calls, [], argv)
            self.assertEqual(self.calls, [], argv)
            self.assertFalse(self.key_path.exists())
            self.assertFalse(self.state_path.exists())
            self.assertTrue(all(line.startswith("DRY-RUN ") for line in self.lines), self.lines)

        self.lines.clear()
        self.run_cli("up", "--dry-run")
        printed = self.output()
        for needle in (
            "aws ec2.describe_instances(",
            "aws ssm.get_parameter(",
            "aws ec2.create_key_pair(",
            "aws ec2.create_security_group(",
            "aws ec2.authorize_security_group_ingress(",
            "aws ec2.run_instances(",
            '"InstanceInitiatedShutdownBehavior": "terminate"',
            "shutdown -h +120",
            '"CidrIp": "<caller public ip>/32"',
        ):
            self.assertIn(needle, printed)

        self.lines.clear()
        self.run_cli("down", "--dry-run")
        printed = self.output()
        for needle in ("terminate_instances", "delete_security_group", "delete_key_pair"):
            self.assertIn(needle, printed)

        self.lines.clear()
        self.run_cli("run-rig", "--dry-run", "--", "--only", "chat-plain")
        printed = self.output()
        self.assertIn("-L 127.0.0.1:18000:127.0.0.1:8000", printed)
        self.assertIn("--bin harness-rig -- run --base-url http://127.0.0.1:18000/v1", printed)
        self.assertIn("--only chat-plain", printed)

    # -- down -------------------------------------------------------------

    def test_down_deletes_every_tagged_resource_and_reports_cost(self):
        self.assertEqual(self.run_cli("up"), 0)
        self.calls.clear()
        self.lines.clear()
        self.assertEqual(self.run_cli("down"), 0)

        self.assertEqual(self.call("terminate_instances")["InstanceIds"], ["i-123"])
        self.assertEqual(self.call("wait:instance_terminated")["InstanceIds"], ["i-123"])
        self.assertEqual(self.call("delete_security_group")["GroupId"], "sg-1")
        self.assertEqual(self.call("delete_key_pair")["KeyPairId"], "key-1")
        for name in ("describe_instances", "describe_security_groups", "describe_key_pairs"):
            filters = self.call(name)["Filters"]
            self.assertIn({"Name": "tag:" + gpu_host.TAG_KEY, "Values": ["1"]}, filters, name)
        order = [name for name, _ in self.calls]
        self.assertLess(order.index("wait:instance_terminated"), order.index("delete_security_group"))

        self.assertEqual(self.ec2.instances["i-123"]["State"]["Name"], "terminated")
        self.assertEqual(self.ec2.groups, {})
        self.assertEqual(self.ec2.keys, {})
        self.assertFalse(self.key_path.exists())
        self.assertFalse(self.state_path.exists())

        printed = self.output()
        self.assertIn("2.00 hours, approx. $2.02", printed)  # 2 h x $1.01
        self.assertIn("approximate compute cost: $2.02", printed)

        # Nothing left: a second down is a no-op, and up works again.
        self.calls.clear()
        self.assertEqual(self.run_cli("down"), 0)
        self.assertFalse([c for c in self.calls if c[0] in ("terminate_instances", "delete_key_pair")])

    def test_down_removes_leftovers_when_no_instance_exists(self):
        self.ec2.groups["sg-old"] = {"GroupId": "sg-old"}
        self.ec2.keys["key-old"] = {"KeyPairId": "key-old"}
        self.assertEqual(self.run_cli("down"), 0)
        self.assertEqual(self.ec2.groups, {})
        self.assertEqual(self.ec2.keys, {})

    def test_cost_table_is_marked_approximate(self):
        self.assertEqual(gpu_host.approx_cost("g5.xlarge", 2.0), 2.02)
        self.assertIsNone(gpu_host.approx_cost("x9.unknown", 2.0))
        self.assertEqual(gpu_host.hours_since("2026-12-04T10:00:00Z", NOW), 2.0)

    # -- status and run-rig ----------------------------------------------

    def test_status_probe_records_gpu_driver_version_and_models(self):
        self.assertEqual(self.run_cli("up"), 0)
        commands = []

        def run(command, **kwargs):
            commands.append(command)
            remote = command[-1]
            if remote.startswith("nvidia-smi"):
                return Completed("NVIDIA A10G, 550.127.05, 23028 MiB\n")
            if remote.endswith("--version"):
                return Completed("glyd 0.36.0 (engine: linked)\n")
            return Completed(json.dumps({"object": "list", "data": [{"id": "Qwen/Qwen3.5-9B"}]}))

        self.lines.clear()
        self.assertEqual(self.run_cli("status", "--probe", run=run), 0)
        host = json.loads(self.state_path.read_text())["host"]
        self.assertEqual(host["gpu"], "NVIDIA A10G")
        self.assertEqual(host["driver"], "550.127.05")
        self.assertEqual(host["glyd_version"], "glyd 0.36.0 (engine: linked)")
        self.assertEqual(host["models"], ["Qwen/Qwen3.5-9B"])
        self.assertEqual(len(commands), 3)
        for command in commands:
            self.assertEqual(command[:3], ["ssh", "-i", str(self.key_path)])
            self.assertIn("ubuntu@198.51.100.20", command)
        self.assertIn("up 2.00 h", self.output())
        self.assertIn("(approximate)", self.output())

    def test_run_rig_tunnels_to_loopback_and_passes_arguments_through(self):
        self.assertEqual(self.run_cli("up"), 0)
        started = []
        ran = []

        class Tunnel:
            terminated = False

            def terminate(self):
                Tunnel.terminated = True

            def wait(self, timeout=None):
                return 0

        def popen(command, **kwargs):
            started.append(command)
            return Tunnel()

        def run(command, **kwargs):
            ran.append((command, kwargs))
            return Completed(returncode=1)

        fetched = []

        def fetch(url):
            fetched.append(url)
            return "{}"

        code = self.run_cli(
            "run-rig", "--label", "a10g", "--", "--only", "chat-plain", popen=popen, run=run, fetch=fetch
        )
        self.assertEqual(code, 1)  # the rig's own exit status
        self.assertEqual(len(started), 1)
        tunnel = started[0]
        self.assertIn("-N", tunnel)
        self.assertEqual(tunnel[tunnel.index("-L") + 1], "127.0.0.1:18000:127.0.0.1:8000")
        self.assertEqual(tunnel[-1], "ubuntu@198.51.100.20")
        self.assertEqual(fetched, ["http://127.0.0.1:18000/v1/models"])
        command = ran[0][0]
        self.assertEqual(command[:7], ["cargo", "run", "--release", "--package", "os-benchmark", "--bin", "harness-rig"])
        self.assertEqual(command[command.index("--base-url") + 1], "http://127.0.0.1:18000/v1")
        self.assertEqual(command[command.index("--model") + 1], "Qwen/Qwen3.5-9B")
        self.assertEqual(command[command.index("--label") + 1], "a10g")
        self.assertEqual(command[-2:], ["--only", "chat-plain"])
        self.assertTrue(Tunnel.terminated)

    def test_run_rig_without_a_host_is_refused(self):
        self.assertEqual(self.run_cli("run-rig"), 2)
        self.assertIn("run `gpu_host.py up` first", self.output())

    def test_source_never_handles_aws_secrets(self):
        source = (Path(__file__).resolve().parents[1] / "gpu_host.py").read_text()
        for forbidden in ("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "aws_session_token", "print(key"):
            self.assertNotIn(forbidden, source)
        # boto3 is imported lazily, inside the client factory only.
        self.assertNotIn("\nimport boto3", source)
        self.assertNotIn("\nfrom boto3", source)


if __name__ == "__main__":
    unittest.main()
