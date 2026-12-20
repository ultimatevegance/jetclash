"""Transfer original package bytes and publish a fully verified GitHub draft."""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import tomllib


REPO = "ultimatevegance/jetclash"
# Publication is paused. Set one exact, newly approved ref together with the
# workflow's tag filter after verifying the TUN lifecycle on the release builds.
RELEASE_REF = None
WITHDRAWN = frozenset({"v0.0.1"})
# A distribution change is a reviewed source change. Never select the
# authorization model based on whether a certificate happens to be available.
MACOS_DISTRIBUTION = "local"
GROUPS = {
    "aarch64-apple-darwin": {"JetClash-macos-arm64.dmg", "JetClash-macos-arm64.zip"},
    "x86_64-apple-darwin": {"JetClash-macos-x86_64.dmg", "JetClash-macos-x86_64.zip"},
    "x86_64-pc-windows-msvc": {"JetClash-windows-x86_64.zip"},
    "x86_64-unknown-linux-gnu": {"JetClash-linux-x86_64.zip", "JetClash-linux-amd64.deb",
                                 "JetClash-engine-sources.tar.gz"},
}
ASSETS = set.union(*GROUPS.values())
SUMS = "SHA256SUMS.txt"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version_tag(manifest, ref):
    tag = "v" + tomllib.loads(manifest)["package"]["version"]
    require(re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag),
            "Expected numeric vN.N.N")
    require(tag not in WITHDRAWN, "Withdrawn version")
    if ref.startswith("refs/tags/"):
        require(ref == f"refs/tags/{tag}", "Tag does not match Cargo.toml")
    return tag


def release_push():
    """The signing and publishing jobs share a single, normally closed gate."""
    ref = os.environ.get("GITHUB_REF", "")
    require(RELEASE_REF is not None and ref == RELEASE_REF
            and re.fullmatch(r"refs/tags/v[0-9]+\.[0-9]+\.[0-9]+", ref)
            and ref.removeprefix("refs/tags/") not in WITHDRAWN
            and os.environ.get("GITHUB_REPOSITORY") == REPO
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and re.fullmatch("[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
            "Signing and publication require an approved JetClash tag push")


def macos_distribution(ref):
    if not ref.startswith("refs/tags/"):
        require(ref.startswith("refs/heads/"), "Expected a branch or approved tag")
        return "local"
    release_push()
    require(MACOS_DISTRIBUTION in ("local", "developer-id"), "Unknown macOS distribution")
    return MACOS_DISTRIBUTION


def digest(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size,
            "Expected a non-empty regular asset")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sums(folder, names):
    return "".join(f"{digest(folder / name)}  {name}\n" for name in sorted(names)).encode()


def verify(folder, names):
    require(not folder.is_symlink() and {p.name for p in folder.iterdir()} == names | {SUMS},
            "Unexpected or missing release files")
    checksum = digest(folder / SUMS)
    require((folder / SUMS).read_bytes() == sums(folder, names), "Asset SHA-256 mismatch")
    return checksum


def stage(dist, output, target):
    names = GROUPS[target]
    manifest = sums(dist, names)
    output.mkdir()
    for name in names:
        (dist / name).rename(output / name)
    (output / SUMS).write_bytes(manifest)


def assemble(incoming, output):
    require({p.name for p in incoming.iterdir()} == {"native-" + t for t in GROUPS},
            "Unexpected or missing native builds")
    output.mkdir()
    for target, names in GROUPS.items():
        folder = incoming / ("native-" + target)
        verify(folder, names)
        for name in names:
            (folder / name).rename(output / name)
    (output / SUMS).write_bytes(sums(output, ASSETS))
    return verify(output, ASSETS)


def api(endpoint, method="GET", *, payload=None, upload=None):
    # Fixed origins, no redirect following or token in argv. Stream large uploads.
    headers = {"Authorization": "Bearer " + os.environ["GH_TOKEN"],
               "Accept": "application/vnd.github+json", "User-Agent": "JetClash-release",
               "X-GitHub-Api-Version": "2022-11-28"}
    origin = "uploads.github.com" if upload else "api.github.com"
    conn = http.client.HTTPSConnection(origin, timeout=300)
    path = f"/repos/{REPO}/{endpoint}"
    try:
        if upload:
            headers["Content-Type"] = "application/octet-stream"
            headers["Content-Length"] = str(upload.stat().st_size)
            with upload.open("rb") as stream:
                conn.request(method, path, stream, headers)
        else:
            headers["Content-Type"] = "application/json"
            conn.request(method, path, json.dumps(payload) if payload else None, headers)
        response = conn.getresponse()
        require(response.status in (200, 201), f"GitHub {method} {endpoint}: HTTP {response.status}")
        return json.load(response)
    finally:
        conn.close()


def text_at(path, sha):
    data = api(f"contents/{path}?ref={sha}")
    require(data["type"] == "file" and data["encoding"] == "base64", "Invalid release metadata")
    return base64.b64decode(data["content"]).decode("utf-8")


def check_tag(tag, sha):
    obj = api("git/ref/tags/" + tag)["object"]
    # Both lightweight and annotated tags must still point at the tested commit.
    if obj["type"] == "tag":
        obj = api("git/tags/" + obj["sha"])["object"]
    require(obj["type"] == "commit" and obj["sha"] == sha, "Tag moved since CI started")


def new_draft(tag, sha, notes):
    # Never reuse or edit an existing release, even a partially uploaded draft.
    page = 1
    while True:
        releases = api(f"releases?per_page=100&page={page}")
        require(all(r["tag_name"] != tag for r in releases), "Release or draft already exists")
        if len(releases) < 100:
            break
        page += 1
    check_tag(tag, sha)
    draft = api("releases", "POST", payload={"tag_name": tag, "target_commitish": sha,
                "name": "JetClash " + tag, "body": notes, "draft": True, "prerelease": False})
    require(draft["draft"] and draft["tag_name"] == tag and not draft["assets"],
            "Expected a new empty draft")
    return f"releases/{int(draft['id'])}"


def check_draft(draft, tag, expected):
    require(draft["draft"] and draft["tag_name"] == tag and not draft["prerelease"],
            "Draft changed during upload")
    assets = draft["assets"]
    require(len(assets) == len(expected) and {item["name"] for item in assets} == expected.keys(),
            "Remote asset inventory mismatch")
    for item in assets:
        require(item["state"] == "uploaded" and (item["size"], item["digest"]) == expected[item["name"]],
                "Remote asset size, state or SHA-256 mismatch")


def publish(folder):
    release_push()
    ref, sha = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    require(verify(folder, ASSETS) == os.environ["MANIFEST_SHA256"], "Manifest changed in transit")
    require(text_at("scripts/release-assets.py", sha).encode("utf-8") == Path(__file__).read_bytes(),
            "Publisher differs from tested tag")
    tag = version_tag(text_at("Cargo.toml", sha), ref)
    notes = text_at(f"docs/releases/{tag}.md", sha)
    require(notes.strip(), "Empty release notes")
    expected = {}
    for name in sorted(ASSETS | {SUMS}):
        path = folder / name
        expected[name] = (path.stat().st_size, "sha256:" + digest(path))
    release = new_draft(tag, sha, notes)
    for name in expected:
        api(f"{release}/assets?name={name}", "POST", upload=folder / name)
    check_tag(tag, sha)
    check_draft(api(release), tag, expected)
    result = api(release, "PATCH", payload={"draft": False})
    require(not result["draft"] and result["tag_name"] == tag, "Release did not publish")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=["check", "stage", "assemble", "publish"])
    task = parser.parse_args().task
    if task == "check":
        ref = os.environ["GITHUB_REF"]
        distribution = macos_distribution(ref)
        tag = version_tag(Path("Cargo.toml").read_text("utf-8"), ref)
        notes = Path("docs/releases") / f"{tag}.md"
        require(not notes.is_symlink() and notes.read_text("utf-8").strip(), "Missing release notes")
        if "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                print("macos=" + distribution, file=out)
    elif task == "stage":
        stage(Path("dist"), Path("staged"), os.environ["NATIVE_TARGET"])
    elif task == "assemble":
        checksum = assemble(Path("incoming"), Path("release"))
        print(f"{SUMS} SHA-256: {checksum}")
        print((Path("release") / SUMS).read_text("ascii"), end="")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("manifest=" + checksum, file=out)
    else:
        publish(Path("release"))


if __name__ == "__main__":
    main()
