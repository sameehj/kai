---
layout: page
title: "Words we use"
description: Plain explanations of AI agent, .env file, hook, sandbox, Endpoint Security, MCP server, prompt injection and other words about keeping keys safe.
eyebrow: Glossary
lead: "Short explanations, without the jargon."
permalink: /glossary/
---

## AI agent

A program that lets an AI model do things on your computer, such as open files and run commands. Claude Code and Codex are examples.

## API key

A password that one program uses to talk to another. Anyone who has it can usually act as you, and may spend your money.

## .env file

A plain text file in a project that holds its settings, often including keys and passwords.

## Endpoint Security

Apple's system for security apps. macOS asks the app before certain things happen, such as a program opening a file. Kai uses it to block agents from your keys.

## Hook

A checkpoint inside an agent. Before the agent acts, it asks another program whether to continue. A hook sees the request, not what a script does afterwards. [Why that matters]({{ '/compare/hook-guards/' | relative_url }}).

## Masking

Replacing a secret with a label before someone sees it. Kai shows your agent `<kai-hidden:NAME>` in place of the value.

## MCP server

A small program that gives an agent extra abilities, such as reading your calendar. It often runs on your computer with your access.

## Prompt injection

Text that tricks an AI into doing something you didn't ask for. It can hide in a web page, a README or an email the agent reads.

## Sandbox

A closed space where a program can reach only what you allow. Kai isn't a sandbox. [How they differ]({{ '/compare/agent-sandboxes/' | relative_url }}).

## Wrapper

A program you start your agent through, so it can add limits. Kai doesn't need one to block keys. For `.env` in agents other than Claude Code, single commands go through `kai run`.
