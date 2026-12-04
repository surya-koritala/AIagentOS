#!/usr/bin/env python3
"""Bring up one short-lived EC2 GPU host that serves a model with Glyd.

Subcommands: ``up``, ``status``, ``down``, ``run-rig``. Every subcommand takes
``--dry-run``, which prints the exact API calls and commands it would make and
makes none.

The host is for the live-model harness rig (``benchmarks/harness/README.md``).
Glyd is one provider the rig can talk to, not a requirement of the rig.

Safety properties, each covered by ``scripts/tests/test_gpu_host.py``:

* the instance always has ``InstanceInitiatedShutdownBehavior=terminate`` and
  user-data whose first action schedules ``shutdown -h +<max-minutes>``;
* the security group allows SSH from one ``/32`` and nothing else, and the
  model port is never opened: the rig reaches it through an SSH tunnel;
* a second ``up`` is refused while a tagged instance exists;
* ``down`` removes every resource carrying the tag;
* no credential is read, printed or stored by this script. AWS credentials
  come from the standard chain. The generated SSH private key is written once
  to a file with mode 0600 and never printed.

This script has not been run against AWS. See the README section named above.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

TAG_KEY = "starlings-harness-rig"
TAG_VALUE = "1"
RESOURCE_NAME = "starlings-harness-rig"

DEFAULT_INSTANCE_TYPE = "g5.xlarge"
DEFAULT_MAX_MINUTES = 120
DEFAULT_VOLUME_GB = 100
DEFAULT_REMOTE_PORT = 8000
DEFAULT_LOCAL_PORT = 18000
DEFAULT_SSH_USER = "ubuntu"
# README example model of the Glyd engine. A gated model needs `glyd login` on
# the host first (see the README section).
DEFAULT_MODEL = "Qwen/Qwen3.5-9B"

# Public SSM parameter of the AWS Deep Learning Base AMI with the NVIDIA
# driver on Ubuntu 22.04. Override with --ami-ssm-parameter or --ami-id.
DEFAULT_AMI_SSM_PARAMETER = (
    "/aws/service/deeplearning/ami/x86_64/"
    "base-oss-nvidia-driver-gpu-ubuntu-22.04/latest/ami-id"
)

# Glyd's documented installer and serve command (Glyd README "Get started",
# docs/guide/src/install.md, docs/serve-api.md "Start, ready, stop").
GLYD_INSTALL_COMMAND = "curl -LsSf https://getglyd.com/install.sh | GLYD_NO_SERVICE=1 sh"
GLYD_BINARY = "/home/{user}/.local/bin/glyd"

# APPROXIMATE on-demand Linux prices in USD per hour (us-east-1, 2026). They
# differ by region and change over time; storage and data transfer are not
# included. Use the AWS bill for real numbers.
APPROX_USD_PER_HOUR = {
    "g4dn.xlarge": 0.53,
    "g4dn.2xlarge": 0.75,
    "g5.xlarge": 1.01,
    "g5.2xlarge": 1.21,
    "g5.4xlarge": 1.62,
    "g5.8xlarge": 2.45,
    "g5.12xlarge": 5.67,
    "g6.xlarge": 0.80,
    "g6.2xlarge": 0.98,
    "g6e.xlarge": 1.86,
    "g6e.2xlarge": 2.24,
    "p3.2xlarge": 3.06,
}

LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]
MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]*$")


class GpuHostError(Exception):
    """A refusal or failure with a message meant for the user."""


# --------------------------------------------------------------------------
# AWS access
# --------------------------------------------------------------------------


def boto3_client_factory(region: Optional[str]) -> Callable[[str], Any]:
    """Return a function that builds boto3 clients; boto3 is imported lazily."""

    def factory(service: str) -> Any:
        try:
            import boto3  # type: ignore
        except ImportError as error:  # pragma: no cover - depends on the host
            raise GpuHostError(
                "boto3 is required for this command and is not installed. "
                "Install it with: python3 -m pip install boto3"
            ) from error
        return boto3.client(service, region_name=region) if region else boto3.client(service)

    return factory


class Aws:
    """Every AWS call goes through here, so --dry-run can print instead."""

    def __init__(
        self,
        client_factory: Callable[[str], Any],
        dry_run: bool,
        out: Callable[[str], None],
    ) -> None:
        self._factory = client_factory
        self._clients: Dict[str, Any] = {}
        self.dry_run = dry_run
        self._out = out

    def client(self, service: str) -> Any:
        if self.dry_run:
            raise AssertionError("no AWS client may be built in a dry run")
        if service not in self._clients:
            self._clients[service] = self._factory(service)
        return self._clients[service]

    def call(self, service: str, operation: str, **kwargs: Any) -> Any:
        if self.dry_run:
            self._out(
                "DRY-RUN aws {}.{}({})".format(
                    service, operation, json.dumps(kwargs, sort_keys=True, default=str)
                )
            )
            return None
        return getattr(self.client(service), operation)(**kwargs)

    def wait(self, service: str, waiter: str, **kwargs: Any) -> None:
        if self.dry_run:
            self._out(
                "DRY-RUN aws {}.wait({!r}, {})".format(
                    service, waiter, json.dumps(kwargs, sort_keys=True, default=str)
                )
            )
            return
        self.client(service).get_waiter(waiter).wait(**kwargs)


def tag_filter() -> List[Dict[str, Any]]:
    return [{"Name": "tag:" + TAG_KEY, "Values": [TAG_VALUE]}]


def tag_spec(resource_type: str) -> Dict[str, Any]:
    return {
        "ResourceType": resource_type,
        "Tags": [
            {"Key": TAG_KEY, "Value": TAG_VALUE},
            {"Key": "Name", "Value": RESOURCE_NAME},
        ],
    }


def is_client_error(error: Exception, *codes: str) -> bool:
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        return False
    return response.get("Error", {}).get("Code") in codes


# --------------------------------------------------------------------------
# Pure helpers
# --------------------------------------------------------------------------


def ssh_cidr(public_ip: str) -> str:
    """The /32 for the caller's public IPv4 address."""
    try:
        address = ipaddress.ip_address(public_ip.strip())
    except ValueError as error:
        raise GpuHostError("not an IP address: {!r}".format(public_ip)) from error
    if address.version != 4:
        raise GpuHostError("an IPv4 address is needed for the SSH rule, got {}".format(address))
    if address.is_private or address.is_loopback or address.is_unspecified:
        raise GpuHostError("{} is not a public address".format(address))
    return "{}/32".format(address)


def discover_public_ip(fetch: Optional[Callable[[str], str]] = None) -> str:
    """Ask checkip.amazonaws.com for the caller's public address."""
    url = "https://checkip.amazonaws.com"
    if fetch is not None:
        return fetch(url).strip()
    with urllib.request.urlopen(url, timeout=15) as response:  # noqa: S310 - fixed https URL
        return response.read().decode("ascii").strip()


def validate_model(model: str) -> str:
    if not MODEL_PATTERN.match(model):
        raise GpuHostError(
            "model {!r} has characters outside letters, digits and . _ / : -".format(model)
        )
    return model


def build_user_data(model: str, max_minutes: int, port: int, user: str = DEFAULT_SSH_USER) -> str:
    """Instance boot script. Its first action is the shutdown timer."""
    if max_minutes < 1:
        raise GpuHostError("--max-minutes must be at least 1")
    validate_model(model)
    glyd = GLYD_BINARY.format(user=user)
    serve = "{} serve {} --host 127.0.0.1 --port {}".format(glyd, shlex.quote(model), int(port))
    return "\n".join(
        [
            "#!/bin/bash",
            "# starlings-harness-rig host; written by scripts/gpu_host.py.",
            "# First: the hard time limit. With InstanceInitiatedShutdownBehavior=terminate",
            "# this terminates the instance even if everything below fails.",
            "shutdown -h +{} 'starlings-harness-rig time limit reached'".format(int(max_minutes)),
            "exec > /var/log/starlings-harness-rig.log 2>&1",
            "set -x",
            "nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader || true",
            "# Glyd's documented installer, without its background service.",
            "sudo -u {user} -H sh -c {cmd}".format(user=user, cmd=shlex.quote(GLYD_INSTALL_COMMAND)),
            "{} --version || true".format(glyd),
            "# Serve on loopback only; the rig connects through an SSH tunnel.",
            "sudo -u {user} -H sh -c {cmd}".format(
                user=user,
                cmd=shlex.quote(
                    "nohup {} > /home/{}/glyd-serve.log 2>&1 &".format(serve, user)
                ),
            ),
            "",
        ]
    )


def approx_cost(instance_type: str, hours: float) -> Optional[float]:
    rate = APPROX_USD_PER_HOUR.get(instance_type)
    return None if rate is None else round(rate * hours, 2)


def hours_since(launch_time: Any, now: _dt.datetime) -> float:
    if isinstance(launch_time, str):
        launch_time = _dt.datetime.fromisoformat(launch_time.replace("Z", "+00:00"))
    if launch_time.tzinfo is None:
        launch_time = launch_time.replace(tzinfo=_dt.timezone.utc)
    return max(0.0, (now - launch_time).total_seconds() / 3600.0)


def write_private_key(path: Path, material: str) -> None:
    """Create the key file with mode 0600; never overwrite an existing file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, material.encode("ascii"))
    finally:
        os.close(descriptor)
    os.chmod(str(path), 0o600)


def read_state(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except ValueError as error:
        raise GpuHostError("state file {} is not valid JSON: {}".format(path, error)) from error


def write_state(path: Path, state: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True, default=str) + "\n")


def ssh_base(key_path: Path, user: str, host: str) -> List[str]:
    return [
        "ssh",
        "-i",
        str(key_path),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "BatchMode=yes",
        "{}@{}".format(user, host),
    ]


# --------------------------------------------------------------------------
# Context
# --------------------------------------------------------------------------


class Context:
    """Injected effects, so the tests can replace AWS, SSH and the clock."""

    def __init__(
        self,
        aws: Aws,
        out: Callable[[str], None],
        run: Optional[Callable[..., Any]] = None,
        popen: Optional[Callable[..., Any]] = None,
        fetch: Optional[Callable[[str], str]] = None,
        now: Optional[Callable[[], _dt.datetime]] = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.aws = aws
        self.out = out
        self.run = run or subprocess.run
        self.popen = popen or subprocess.Popen
        self.fetch = fetch
        self.now = now or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self.sleep = sleep


def describe_tagged_instances(ctx: Context) -> List[Dict[str, Any]]:
    response = ctx.aws.call(
        "ec2",
        "describe_instances",
        Filters=tag_filter() + [{"Name": "instance-state-name", "Values": LIVE_STATES}],
    )
    instances: List[Dict[str, Any]] = []
    for reservation in (response or {}).get("Reservations", []):
        instances.extend(reservation.get("Instances", []))
    return instances


# --------------------------------------------------------------------------
# up
# --------------------------------------------------------------------------


def cmd_up(args: argparse.Namespace, ctx: Context) -> int:
    key_path = Path(args.key_path).expanduser()
    state_path = Path(args.state_file).expanduser()
    user_data = build_user_data(args.model, args.max_minutes, args.port)
    dry = ctx.aws.dry_run

    existing = describe_tagged_instances(ctx)
    if existing:
        ids = ", ".join(instance["InstanceId"] for instance in existing)
        raise GpuHostError(
            "refusing to launch: an instance tagged {} already exists ({}). "
            "Run `gpu_host.py down` first.".format(TAG_KEY, ids)
        )
    if not dry and key_path.exists():
        raise GpuHostError(
            "refusing to launch: {} already exists. Run `gpu_host.py down`, or pass "
            "another --key-path.".format(key_path)
        )

    if args.ssh_cidr:
        try:
            network = ipaddress.ip_network(args.ssh_cidr, strict=True)
        except ValueError as error:
            raise GpuHostError("--ssh-cidr is not a valid network: {}".format(error)) from error
        if network.version != 4 or network.prefixlen != 32:
            raise GpuHostError("--ssh-cidr must be a single IPv4 address written as a /32")
        cidr = str(network)
    elif dry:
        ctx.out("DRY-RUN GET https://checkip.amazonaws.com (the caller's public IP)")
        cidr = "<caller public ip>/32"
    else:
        cidr = ssh_cidr(discover_public_ip(ctx.fetch))

    if args.ami_id:
        ami_id = args.ami_id
    else:
        response = ctx.aws.call("ssm", "get_parameter", Name=args.ami_ssm_parameter)
        ami_id = "<ami id from ssm>" if dry else response["Parameter"]["Value"]

    if args.subnet_id:
        subnets = ctx.aws.call("ec2", "describe_subnets", SubnetIds=[args.subnet_id])
        vpc_id = "<vpc of the subnet>" if dry else subnets["Subnets"][0]["VpcId"]
    else:
        vpcs = ctx.aws.call(
            "ec2", "describe_vpcs", Filters=[{"Name": "is-default", "Values": ["true"]}]
        )
        if dry:
            vpc_id = "<default vpc id>"
        elif not vpcs.get("Vpcs"):
            raise GpuHostError("this region has no default VPC; pass --subnet-id")
        else:
            vpc_id = vpcs["Vpcs"][0]["VpcId"]

    created: Dict[str, Any] = {}
    try:
        key = ctx.aws.call(
            "ec2",
            "create_key_pair",
            KeyName=RESOURCE_NAME,
            KeyType="ed25519",
            TagSpecifications=[tag_spec("key-pair")],
        )
        created["key_pair"] = RESOURCE_NAME
        if dry:
            ctx.out("DRY-RUN write the private key to {} with mode 0600".format(key_path))
        else:
            write_private_key(key_path, key["KeyMaterial"])

        group = ctx.aws.call(
            "ec2",
            "create_security_group",
            GroupName=RESOURCE_NAME,
            Description="starlings harness rig: SSH from one address only",
            VpcId=vpc_id,
            TagSpecifications=[tag_spec("security-group")],
        )
        group_id = "<security group id>" if dry else group["GroupId"]
        created["security_group"] = group_id
        ctx.aws.call(
            "ec2",
            "authorize_security_group_ingress",
            GroupId=group_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": cidr, "Description": "caller SSH"}],
                }
            ],
        )

        launch: Dict[str, Any] = {
            "ImageId": ami_id,
            "InstanceType": args.instance_type,
            "KeyName": RESOURCE_NAME,
            "MinCount": 1,
            "MaxCount": 1,
            "SecurityGroupIds": [group_id],
            "InstanceInitiatedShutdownBehavior": "terminate",
            "UserData": user_data,
            "BlockDeviceMappings": [
                {
                    "DeviceName": "/dev/sda1",
                    "Ebs": {
                        "VolumeSize": args.volume_gb,
                        "VolumeType": "gp3",
                        "DeleteOnTermination": True,
                    },
                }
            ],
            "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
            "TagSpecifications": [tag_spec("instance"), tag_spec("volume")],
        }
        if args.subnet_id:
            launch["SubnetId"] = args.subnet_id
        reservation = ctx.aws.call("ec2", "run_instances", **launch)
        instance_id = "<instance id>" if dry else reservation["Instances"][0]["InstanceId"]
        created["instance"] = instance_id
    except Exception:
        if not dry:
            ctx.out("launch failed; removing what was created")
            cleanup_tagged(ctx, key_path=key_path, state_path=None)
        raise

    ctx.aws.wait("ec2", "instance_running", InstanceIds=[instance_id])
    described = ctx.aws.call("ec2", "describe_instances", InstanceIds=[instance_id])
    if dry:
        ctx.out("DRY-RUN write the state file {}".format(state_path))
        ctx.out("DRY-RUN nothing was created")
        return 0

    instance = described["Reservations"][0]["Instances"][0]
    state = {
        "region": args.region,
        "instance_id": instance_id,
        "instance_type": args.instance_type,
        "ami_id": ami_id,
        "public_ip": instance.get("PublicIpAddress"),
        "launch_time": instance.get("LaunchTime"),
        "security_group_id": group_id,
        "key_name": RESOURCE_NAME,
        "key_path": str(key_path),
        "ssh_cidr": cidr,
        "ssh_user": DEFAULT_SSH_USER,
        "model": args.model,
        "remote_port": args.port,
        "max_minutes": args.max_minutes,
        "host": None,
    }
    write_state(state_path, state)
    ctx.out("launched {} ({}) at {}".format(instance_id, args.instance_type, state["public_ip"]))
    ctx.out(
        "it terminates itself {} minutes after boot; `gpu_host.py down` removes it sooner".format(
            args.max_minutes
        )
    )
    ctx.out("state: {}".format(state_path))
    ctx.out("next: gpu_host.py status --probe   (Glyd needs a few minutes to install and load)")
    return 0


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------

PROBE_COMMANDS = {
    "gpu": "nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader",
    "glyd_version": GLYD_BINARY.format(user=DEFAULT_SSH_USER) + " --version",
    "models": "curl -s http://127.0.0.1:{port}/v1/models",
}


def probe_host(ctx: Context, state: Dict[str, Any], key_path: Path) -> Dict[str, Any]:
    """Read GPU, driver, Glyd version and the model list over SSH."""
    host: Dict[str, Any] = {"probed_at": ctx.now().isoformat()}
    base = ssh_base(key_path, state.get("ssh_user", DEFAULT_SSH_USER), state["public_ip"])
    for name, template in PROBE_COMMANDS.items():
        command = base + [template.format(port=state.get("remote_port", DEFAULT_REMOTE_PORT))]
        if ctx.aws.dry_run:
            ctx.out("DRY-RUN " + " ".join(shlex.quote(part) for part in command))
            continue
        completed = ctx.run(command, capture_output=True, text=True, timeout=60)
        output = (completed.stdout or "").strip()
        if completed.returncode != 0:
            host[name] = None
            host[name + "_error"] = (completed.stderr or "").strip()[-300:]
            continue
        if name == "gpu":
            parts = [part.strip() for part in output.splitlines()[0].split(",")] if output else []
            host["gpu"] = parts[0] if parts else None
            host["driver"] = parts[1] if len(parts) > 1 else None
            host["gpu_memory"] = parts[2] if len(parts) > 2 else None
        elif name == "models":
            try:
                data = json.loads(output)
                host["models"] = [entry.get("id") for entry in data.get("data", [])]
            except ValueError:
                host["models"] = None
                host["models_error"] = "the model endpoint did not answer with JSON yet"
        else:
            host[name] = output.splitlines()[0] if output else None
    return host


def cmd_status(args: argparse.Namespace, ctx: Context) -> int:
    state_path = Path(args.state_file).expanduser()
    state = read_state(state_path)
    instances = describe_tagged_instances(ctx)
    if ctx.aws.dry_run:
        if args.probe:
            state.setdefault("public_ip", "<public ip>")
            probe_host(ctx, state, Path(args.key_path).expanduser())
            ctx.out("DRY-RUN write the probe result to {}".format(state_path))
        return 0
    if not instances:
        ctx.out("no instance tagged {} exists".format(TAG_KEY))
        return 0
    now = ctx.now()
    for instance in instances:
        hours = hours_since(instance.get("LaunchTime", now), now)
        cost = approx_cost(instance.get("InstanceType", ""), hours)
        ctx.out(
            "{} {} {} ip={} up {:.2f} h, approx. cost so far {}".format(
                instance["InstanceId"],
                instance.get("InstanceType"),
                instance.get("State", {}).get("Name"),
                instance.get("PublicIpAddress"),
                hours,
                "unknown (type not in the price table)"
                if cost is None
                else "${:.2f} (approximate)".format(cost),
            )
        )
    if args.probe:
        running = [i for i in instances if i.get("State", {}).get("Name") == "running"]
        if not running:
            raise GpuHostError("--probe needs a running instance")
        state["public_ip"] = running[0].get("PublicIpAddress")
        state["instance_id"] = running[0]["InstanceId"]
        state["host"] = probe_host(ctx, state, Path(args.key_path).expanduser())
        write_state(state_path, state)
        ctx.out(json.dumps(state["host"], indent=2, sort_keys=True))
        ctx.out("recorded in {}".format(state_path))
    return 0


# --------------------------------------------------------------------------
# down
# --------------------------------------------------------------------------


def cleanup_tagged(ctx: Context, key_path: Optional[Path], state_path: Optional[Path]) -> List[Dict[str, Any]]:
    """Terminate and delete every resource carrying the tag."""
    aws = ctx.aws
    instances = describe_tagged_instances(ctx)
    if aws.dry_run:
        aws.call("ec2", "terminate_instances", InstanceIds=["<each instance found above>"])
        aws.wait("ec2", "instance_terminated", InstanceIds=["<each instance found above>"])
    elif instances:
        ids = [instance["InstanceId"] for instance in instances]
        aws.call("ec2", "terminate_instances", InstanceIds=ids)
        aws.wait("ec2", "instance_terminated", InstanceIds=ids)

    groups = aws.call("ec2", "describe_security_groups", Filters=tag_filter())
    if aws.dry_run:
        aws.call("ec2", "delete_security_group", GroupId="<each group found above>")
    else:
        for group in groups.get("SecurityGroups", []):
            for attempt in range(12):
                try:
                    aws.call("ec2", "delete_security_group", GroupId=group["GroupId"])
                    break
                except Exception as error:  # noqa: BLE001 - botocore is optional here
                    if not is_client_error(error, "DependencyViolation") or attempt == 11:
                        raise
                    ctx.sleep(5)

    keys = aws.call("ec2", "describe_key_pairs", Filters=tag_filter())
    if aws.dry_run:
        aws.call("ec2", "delete_key_pair", KeyPairId="<each key pair found above>")
    else:
        for key in keys.get("KeyPairs", []):
            aws.call("ec2", "delete_key_pair", KeyPairId=key["KeyPairId"])

    for path, what in ((key_path, "private key"), (state_path, "state file")):
        if path is None:
            continue
        if aws.dry_run:
            ctx.out("DRY-RUN delete the local {} {}".format(what, path))
        elif path.exists():
            path.unlink()
    return instances


def cmd_down(args: argparse.Namespace, ctx: Context) -> int:
    key_path = Path(args.key_path).expanduser()
    state_path = Path(args.state_file).expanduser()
    now = ctx.now()
    instances = cleanup_tagged(ctx, key_path=key_path, state_path=state_path)
    if ctx.aws.dry_run:
        ctx.out("DRY-RUN nothing was deleted")
        return 0
    if not instances:
        ctx.out("no instance tagged {} was running; leftover resources were removed".format(TAG_KEY))
        return 0
    total = 0.0
    priced = True
    for instance in instances:
        hours = hours_since(instance.get("LaunchTime", now), now)
        cost = approx_cost(instance.get("InstanceType", ""), hours)
        if cost is None:
            priced = False
            ctx.out(
                "terminated {} ({}): {:.2f} hours; no price for this type in the built-in table".format(
                    instance["InstanceId"], instance.get("InstanceType"), hours
                )
            )
        else:
            total += cost
            ctx.out(
                "terminated {} ({}): {:.2f} hours, approx. ${:.2f}".format(
                    instance["InstanceId"], instance.get("InstanceType"), hours, cost
                )
            )
    if priced:
        ctx.out(
            "approximate compute cost: ${:.2f} (built-in on-demand price table; "
            "storage and data transfer not included; check the AWS bill)".format(total)
        )
    ctx.out("security group, key pair, local key and state file removed")
    return 0


# --------------------------------------------------------------------------
# run-rig
# --------------------------------------------------------------------------


def wait_for_endpoint(ctx: Context, url: str, attempts: int, delay: float) -> bool:
    for _ in range(attempts):
        try:
            if ctx.fetch is not None:
                ctx.fetch(url)
            else:
                with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - loopback
                    response.read()
            return True
        except Exception:  # noqa: BLE001 - any failure means "not up yet"
            ctx.sleep(delay)
    return False


def cmd_run_rig(args: argparse.Namespace, ctx: Context) -> int:
    state_path = Path(args.state_file).expanduser()
    key_path = Path(args.key_path).expanduser()
    state = read_state(state_path)
    dry = ctx.aws.dry_run
    if not state.get("public_ip"):
        if not dry:
            raise GpuHostError("no host in {}; run `gpu_host.py up` first".format(state_path))
        state = {"public_ip": "<public ip>", "model": args.model or DEFAULT_MODEL}
    model = validate_model(args.model or state.get("model") or DEFAULT_MODEL)
    remote_port = int(state.get("remote_port", DEFAULT_REMOTE_PORT))
    base = ssh_base(key_path, state.get("ssh_user", DEFAULT_SSH_USER), state["public_ip"])
    tunnel = base[:-1] + [
        "-N",
        "-o",
        "ExitOnForwardFailure=yes",
        "-L",
        "127.0.0.1:{}:127.0.0.1:{}".format(args.local_port, remote_port),
        base[-1],
    ]
    base_url = "http://127.0.0.1:{}/v1".format(args.local_port)
    rig = [
        "cargo",
        "run",
        "--release",
        "--package",
        "os-benchmark",
        "--bin",
        "harness-rig",
        "--",
        "run",
        "--base-url",
        base_url,
        "--model",
        model,
        "--label",
        args.label or "glyd-" + re.sub(r"[^A-Za-z0-9._-]+", "-", model),
    ] + list(args.rig_args)
    if dry:
        ctx.out("DRY-RUN " + " ".join(shlex.quote(part) for part in tunnel) + "   (background)")
        ctx.out("DRY-RUN wait for {}/models".format(base_url))
        ctx.out("DRY-RUN " + " ".join(shlex.quote(part) for part in rig))
        ctx.out("DRY-RUN stop the tunnel")
        return 0

    process = ctx.popen(tunnel)
    try:
        if not wait_for_endpoint(ctx, base_url + "/models", attempts=args.wait_attempts, delay=10):
            raise GpuHostError(
                "the model endpoint did not answer through the tunnel. Glyd may still be "
                "installing or loading: see /var/log/starlings-harness-rig.log and "
                "~/glyd-serve.log on the host."
            )
        completed = ctx.run(rig, cwd=str(Path(__file__).resolve().parents[1]))
        return int(completed.returncode)
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except Exception:  # noqa: BLE001 - last resort
            process.kill()


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def default_dir() -> Path:
    return Path(os.environ.get("STARLINGS_GPU_HOST_DIR", "~/.starlings/gpu-host")).expanduser()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gpu_host.py",
        description="One short-lived EC2 GPU host serving a model with Glyd, for the harness rig.",
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--region",
        default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
        help="AWS region (default: AWS_REGION, then AWS_DEFAULT_REGION, then the profile's)",
    )
    common.add_argument(
        "--dry-run",
        action="store_true",
        help="print the exact API calls and commands, make none",
    )
    common.add_argument(
        "--state-file",
        default=str(default_dir() / "state.json"),
        help="JSON state file (default: %(default)s)",
    )
    common.add_argument(
        "--key-path",
        default=str(default_dir() / (RESOURCE_NAME + ".pem")),
        help="where the generated SSH private key is stored, mode 0600 (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    up = commands.add_parser("up", parents=[common], help="launch the GPU host")
    up.add_argument("--instance-type", default=DEFAULT_INSTANCE_TYPE)
    up.add_argument("--model", default=DEFAULT_MODEL, help="model `glyd serve` loads")
    up.add_argument(
        "--max-minutes",
        type=int,
        default=DEFAULT_MAX_MINUTES,
        help="the host shuts down and terminates this many minutes after boot",
    )
    up.add_argument("--volume-gb", type=int, default=DEFAULT_VOLUME_GB)
    up.add_argument("--port", type=int, default=DEFAULT_REMOTE_PORT, help="loopback port on the host")
    up.add_argument("--ami-id", help="use this AMI instead of resolving the SSM parameter")
    up.add_argument("--ami-ssm-parameter", default=DEFAULT_AMI_SSM_PARAMETER)
    up.add_argument("--subnet-id", help="launch here instead of the default VPC")
    up.add_argument("--ssh-cidr", help="a /32 to allow SSH from, instead of the detected public IP")
    up.set_defaults(handler=cmd_up)

    status = commands.add_parser("status", parents=[common], help="show the host")
    status.add_argument(
        "--probe",
        action="store_true",
        help="SSH in and record GPU, driver, Glyd version and model list in the state file",
    )
    status.set_defaults(handler=cmd_status)

    down = commands.add_parser("down", parents=[common], help="terminate and delete everything tagged")
    down.set_defaults(handler=cmd_down)

    rig = commands.add_parser(
        "run-rig", parents=[common], help="open an SSH tunnel and run the harness rig through it"
    )
    rig.add_argument("--model", help="model id sent to the endpoint (default: the one in the state file)")
    rig.add_argument("--label")
    rig.add_argument("--local-port", type=int, default=DEFAULT_LOCAL_PORT)
    rig.add_argument("--wait-attempts", type=int, default=60, help="10 s apart")
    rig.add_argument(
        "rig_args",
        nargs=argparse.REMAINDER,
        help="arguments after `--` are passed to `harness-rig run`",
    )
    rig.set_defaults(handler=cmd_run_rig)
    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    client_factory: Optional[Callable[[str], Any]] = None,
    out: Callable[[str], None] = print,
    **effects: Any,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "rig_args", None) and args.rig_args[0] == "--":
        args.rig_args = args.rig_args[1:]
    factory = client_factory or boto3_client_factory(args.region)
    ctx = Context(Aws(factory, args.dry_run, out), out, **effects)
    try:
        return args.handler(args, ctx)
    except GpuHostError as error:
        out("error: {}".format(error))
        return 2


if __name__ == "__main__":
    sys.exit(main())
