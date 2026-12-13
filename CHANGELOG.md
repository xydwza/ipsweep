# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-13

First release. MVP scope: a light TCP connect scanner with an egui front end.

### Added

- Target input accepting CIDR (`192.168.1.0/24`), last-octet range
  (`192.168.1.1-254`), single addresses, and comma- or space-separated lists.
  Malformed input is reported in the UI instead of panicking, and a single
  expression may expand to at most 1,048,576 addresses.
- Port selection: `common`, `top-100` and `top-1000` presets (derived from the
  nmap-services frequency table) plus a custom spec such as `22,80,443` or
  `1-1024`.
- TCP connect scan on tokio with bounded concurrency and a configurable
  per-connection timeout. No root, no raw sockets, no ICMP.
- TCP-only host discovery: the first of a handful of common ports to connect
  marks a host alive and supplies its latency.
- Live results table with status, IP, reverse-DNS hostname, open ports and
  latency, virtualised so large ranges stay cheap to render.
- Progress display with done/total, elapsed time, alive count and open-port
  count, plus Start and Stop. Stop cancels in-flight work promptly.
- CSV and TXT export.
- Dark theme.
