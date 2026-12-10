"""Bounded npm SemVer subset for trusted, offline governance policy.

Compare precedence, never normalize the exact lock/report identity. Supports
canonical full versions including prerelease/build, and the previous restricted
range syntax. Default node-semver prerelease admission is per comparator set
and core tuple. No loose syntax, tags, aliases or target code execution.
"""

import re

from security_npm_scope import require

NUMBER = r"(?:0|[1-9][0-9]{0,8})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
STABLE = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}\Z")
FULL = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})(?:-({IDENTIFIERS}))?(?:\+({IDENTIFIERS}))?\Z")
PARTIAL = re.compile(rf"({NUMBER}|[xX*])(?:\.({NUMBER}|[xX*]))?(?:\.({NUMBER}|[xX*]))?\Z")
COMPARATOR = re.compile(r"(\^|~|>=|<=|>|<|=)?(.+)\Z")


def version_key(value):
    require(isinstance(value, str) and 0 < len(value) <= 256, "Unsupported npm SemVer version")
    match = FULL.fullmatch(value)
    require(match is not None, "Unsupported npm SemVer version")
    major, minor, patch, pre, build = match.groups()
    core = (int(major), int(minor), int(patch))
    # The numeric prerelease subset is deliberately bounded, like the core.
    # Build identifiers can contain leading zeroes but never affect precedence.
    identifiers = []
    for item in pre.split(".") if pre is not None else ():
        if item.isascii() and item.isdigit():
            require(re.fullmatch(NUMBER, item), "Unsupported numeric npm prerelease identifier")
            identifiers.append((0, int(item)))
        else:
            identifiers.append((1, item))
    return core + (int(pre is None), tuple(identifiers))


def stable_version(value):
    require(isinstance(value, str) and STABLE.fullmatch(value), "Unsupported stable npm version")
    return version_key(value)


def release(core):
    return core + (1, ())


def first_prerelease(core):
    return core + (0, ((0, 0),))


def increment(core, index):
    return core[:index] + (core[index] + 1,) + (0,) * (2 - index)


def lower_bound(key, *, keep_build=False):
    # node-semver's GTE0 rewrite happens on expanded comparator text,
    # before constructing a comparator (which discards build metadata).
    # Caret/tilde/partial expansions produce bare lower bounds; a literal
    # full >= or full hyphen lower endpoint can retain a build suffix.
    if not keep_build and key == release((0, 0, 0)):
        return []
    return [("ge", key)]


def parse_token(token):
    match = COMPARATOR.fullmatch(token)
    require(match is not None, "Unsupported npm range token")
    op, body = match.groups()
    if FULL.fullmatch(body):
        low = version_key(body)
        size = 3
        core = low[:3]
    else:
        partial = PARTIAL.fullmatch(body)
        require(partial is not None, "Unsupported npm range token")
        known = []
        missing = False
        for part in partial.groups():
            if part is None or part in ("x", "X", "*"):
                missing = True
            else:
                require(not missing, "Ambiguous npm wildcard")
                known.append(int(part))
        size = len(known)
        core = tuple(known) + (0,) * (3 - size)
        low = release(core)
    if size == 0:
        require(op in (None, "=", "^", "~"), "Unsupported npm wildcard comparator")
        return []
    upper = increment(core, size - 1) if size < 3 else None
    if op == "^":
        index = next((i for i in range(size) if core[i]), size - 1)
        return lower_bound(low) + [("lt", first_prerelease(increment(core, index)))]
    if op == "~":
        return lower_bound(low) + [("lt", first_prerelease(increment(core, min(1, size - 1))))]
    if op in (None, "="):
        return lower_bound(low) + [("lt", first_prerelease(upper))] if upper else [("eq", low)]
    if op == ">=":
        return lower_bound(low, keep_build="+" in body)
    if op == "<":
        return [("lt", first_prerelease(core) if upper else low)]
    if op == ">":
        return [("ge", release(upper))] if upper else [("gt", low)]
    return [("lt", first_prerelease(upper))] if upper else [("le", low)]


def compile_range(spec):
    """Canonical full, partial, wildcard, caret, tilde, comparator/OR, full hyphen.

    No tags, aliases, loose syntax, empty alternatives, ambiguous wildcards or
    partial hyphen endpoints. Accept prerelease/build only on full versions.
    """
    require(isinstance(spec, str) and 0 < len(spec) <= 256 and spec == spec.strip()
            and re.fullmatch(r"[0-9A-Za-z*.^~<>=|+ -]+", spec), "Unsupported npm range")
    branches = spec.split("||")
    require(len(branches) <= 8, "Too many npm range alternatives")
    result = []
    for branch in branches:
        branch = branch.strip(" ")
        require(bool(branch), "Empty npm range alternative")
        if " - " in branch:
            parts = branch.split(" - ")
            require(len(parts) == 2, "Unsupported npm hyphen range")
            lo, hi = map(version_key, parts)
            bounds = lower_bound(lo, keep_build="+" in parts[0]) + [("le", hi)]
        else:
            tokens = branch.split()
            require(0 < len(tokens) <= 16, "Too many npm range comparators")
            bounds = [bound for token in tokens for bound in parse_token(token)]
        result.append(bounds)
    # node-semver collapses an OR containing ANY to ANY; it does not
    # retain an otherwise redundant prerelease branch in that case.
    return [[]] if [] in result else result


def matches(version, ranges):
    for branch in ranges:
        if not all({"eq": version == bound, "ge": version >= bound, "gt": version > bound,
                    "le": version <= bound, "lt": version < bound}[op]
                   for op, bound in branch):
            continue
        # An explicitly admitted prerelease does not admit other core tuples
        # or leak into another OR branch. Synthetic exclusive -0 upper bounds
        # cannot admit a version at their own core because -0 is minimal.
        if version[3] == 0 and not any(bound[3] == 0 and bound[:3] == version[:3]
                                       for _, bound in branch):
            continue
        return True
    return False
