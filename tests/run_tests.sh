#!/bin/sh
# Run from anywhere: the tests are always started from the project root
cd "$(dirname "$0")/.." && python3 -m unittest tests.test_iot_detectors -v
