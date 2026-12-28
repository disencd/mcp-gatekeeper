"""Confused-deputy defenses for MCP servers that proxy a third-party authorization server.

You need this package only if your MCP server uses its *own* static client ID at a third-party
AS (GitHub, Google, Atlassian...) on behalf of many MCP clients. In that topology the third-party
consent cookie would otherwise let any dynamically-registered client silently obtain codes.
"""
