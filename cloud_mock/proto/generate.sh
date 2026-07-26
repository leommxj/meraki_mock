#!/bin/sh
# Regenerate nextunnel_pb2.py / nextunnel_pb2_grpc.py when nextunnel.proto changes.
set -e
cd "$(dirname "$0")"
uv run --with grpcio-tools python -m grpc_tools.protoc \
    -I. --python_out=. --grpc_python_out=. nextunnel.proto
