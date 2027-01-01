# THE GHOST IN THE CACHE

**Category:** Web Exploitation

**Difficulty:** Expert

**Points:** 500

## Challenge Introduction

NEXUS CACHE claims its edge reporting gateway and key-cache node are hardened against unauthorized access. Yet something subtle happens when requests cross between the gateway cache and the origin resolver.

A protected vault sits behind multiple layers of edge caching, scope partitioning, and token verification. Find the parser and normalization discrepancies, poison the right cache partitions, forge an edge token, and claim the flag.

**Your objective:** Exploit the cache inconsistencies and recover the secret from `/api/vault/claim`.

*Every request leaves a shadow. Find the ones that disagree.*

## Target

You have access to the NEXUS CACHE web application.

Start by inspecting `/api/diagnostics` and initializing a session via `POST /api/session`.

## Flag Format

`COOKIES{...}`

## Rules

- Only interact with the provided challenge instance.
- Do not attack the hosting infrastructure or other participants.
- Submit the exact flag through the COOKIES CTF platform.
