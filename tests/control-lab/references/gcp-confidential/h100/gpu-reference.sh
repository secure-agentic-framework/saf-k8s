#!/bin/sh
set -eu
receipt=$(/usr/local/bin/cpu-reference "$@")
case "$receipt" in
  *'"access_decision":"allowed"'*)
    result=$(/cuda-samples/vectorAdd 2>&1) || { printf 'CUDA witness failed\n' >&2; exit 1; }
    case "$result" in
      *'Test PASSED'*) printf '{"schema":"saf-cs-h100-reference/v1","cuda_vector_add_verified":true}\n' ;;
      *) printf 'CUDA witness did not report the exact pass marker\n' >&2; exit 1 ;;
    esac
    ;;
esac
printf '%s\n' "$receipt"
