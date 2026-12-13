"""One DDP update across two designated Linux hosts. No model or data downloads."""

import argparse
import json
import os
import subprocess
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network


def node_ip(value):
    ip = IPv4Address(value)
    if ip not in IPv4Network("10.77.0.0/16") or not 0x100 <= int(ip) & 0xFFFF < 0xFFFF:
        raise argparse.ArgumentTypeError("expected an assigned Connect 2 node IPv4 address")
    return str(ip)


def check_route(local, peer):
    routes = json.loads(subprocess.check_output(
        ["ip", "-j", "-4", "route", "get", peer], timeout=5, text=True
    ))
    if len(routes) != 1 or routes[0].get("dev") != "hsulab0" or routes[0].get("prefsrc") != local:
        raise SystemExit(f"expected {peer} dev hsulab0 src {local}, check the mesh first")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rank", required=True, type=int, choices=[0, 1])
    parser.add_argument("--master", required=True, type=node_ip)
    parser.add_argument("--worker", required=True, type=node_ip)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args()
    if args.master == args.worker or not 1024 <= args.port <= 65535:
        parser.error("use two different hosts and an available unprivileged port")
    hosts = [args.master, args.worker]
    check_route(hosts[args.rank], hosts[1 - args.rank])

    # Exact interface match, IPv4 and Socket transport, even on hosts with RDMA.
    os.environ.update(NCCL_SOCKET_IFNAME="=hsulab0", NCCL_SOCKET_FAMILY="AF_INET",
                      NCCL_NET="Socket", NCCL_IB_DISABLE="1")
    import torch
    import torch.distributed as dist
    from torch.nn.parallel import DistributedDataParallel

    if not torch.cuda.is_available() or not dist.is_nccl_available():
        raise SystemExit("a visible CUDA GPU and NCCL-enabled PyTorch are required")
    torch.cuda.set_device(0)
    dist.init_process_group(
        backend="nccl", init_method=f"tcp://{args.master}:{args.port}",
        rank=args.rank, world_size=2, timeout=timedelta(seconds=60),
    )
    try:
        model = torch.nn.Linear(1, 1, bias=False, device="cuda")
        with torch.no_grad():
            model.weight.fill_(1.0)
        ddp = DistributedDataParallel(model, device_ids=[0])
        optimizer = torch.optim.SGD(ddp.parameters(), lr=0.5)
        # Different gradients (1 and 2) must average to 1.5 on each machine.
        ddp(torch.ones((1, 1), device="cuda")).sum().mul(args.rank + 1).backward()
        optimizer.step()
        weights = [torch.empty_like(model.weight) for _ in hosts]
        dist.all_gather(weights, model.weight.detach())
        result = [weight.item() for weight in weights]
        if result != [0.25, 0.25]:
            raise RuntimeError(f"unexpected DDP result {result}")
        print(f"PASS rank={args.rank} world=2 weights={result}", flush=True)
    finally:
        dist.destroy_process_group()


if __name__ == "__main__":
    main()
