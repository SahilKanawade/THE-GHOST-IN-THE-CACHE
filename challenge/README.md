# THE GHOST IN THE CACHE

**Category:** Web Exploitation

**Difficulty:** Expert

**Points:** 500

## Challenge Introduction

NEXUS CACHE claims its internal reporting system is secure. But something strange happens when requests pass through its infrastructure.

A restricted report is hiding behind an apparently harmless endpoint. Find the inconsistency, exploit the cache, and uncover the secret.

**Your objective:** Retrieve the administrator's hidden report.

*Every request leaves a shadow. Find the one that doesn't belong.*

## Target

You have access to the NEXUS CACHE web application.

Investigate its public reporting endpoint:

`/api/report?account=guest`

## Objective

Retrieve the restricted administrator report and recover the flag.

## Flag Format

`COOKIES{...}`

## Rules

- Only interact with the provided challenge instance.
- Do not attack the hosting infrastructure or other participants.
- Submit the exact flag through the COOKIES CTF platform.
