"""source-pivot: link many AWS identities and accounts back to one attacker source.

A defensive / incident-response CLI that reads CloudTrail events and correlates
activity by *source* (IP, /24 or /48, user-agent family) across principals,
accounts and long time windows -- the axis most detection logic misses because
it groups by principal or session instead.
"""

__version__ = "0.1.0"
