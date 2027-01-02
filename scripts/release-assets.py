"""Transfer original package bytes and publish a fully verified GitHub draft."""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib


REPO = "ultimatevegance/jetclash"
REPO_ID = 1503425207
WORKFLOW_ID = 460609037
# Approved for candidate verification and tag publication.
RELEASE_REF = "refs/tags/v1.0.7"
WITHDRAWN = frozenset({"v0.0.1"})
# A distribution change is a reviewed source change. Never select the
# authorization model based on whether a certificate happens to be available.
MACOS_DISTRIBUTION = "local"
# The protected publisher checks out only this file. Never discover names
# from the downloaded artifact or require a local Cargo.toml here.
PREFIX = "JetClash-" + RELEASE_REF.removeprefix("refs/tags/")
WINDOWS_SETUP = f"{PREFIX}-windows-x86_64-setup.exe"
SOURCES = {"JetClash-engine-sources.tar.gz"}
GROUPS = {
    "aarch64-apple-darwin": {f"{PREFIX}-macos-arm64.dmg", f"{PREFIX}-macos-arm64.zip"},
    "x86_64-apple-darwin": {f"{PREFIX}-macos-x86_64.dmg", f"{PREFIX}-macos-x86_64.zip"},
    "x86_64-pc-windows-msvc": {f"{PREFIX}-windows-x86_64.zip", WINDOWS_SETUP},
    "x86_64-unknown-linux-gnu": {f"{PREFIX}-linux-x86_64.zip", f"{PREFIX}-linux-amd64.deb"} | SOURCES,
}
ASSETS = set.union(*GROUPS.values())
# v1.0.4–v1.0.7 require the exact numeric inventory. v1.0.7 Intel also
# validates its entire companion. Sign the installer in its own distribution.
PRIMARY_ASSETS = ASSETS - GROUPS["x86_64-apple-darwin"] - {WINDOWS_SETUP}
INTEL_ASSETS = GROUPS["x86_64-apple-darwin"] | SOURCES
SETUP_ASSETS = {WINDOWS_SETUP} | SOURCES
COMPANIONS = {"-intel": INTEL_ASSETS, "-windows": SETUP_ASSETS}
SUMS = "SHA256SUMS.txt"
SIGNATURE = SUMS + ".sig"
OPENSSL = "/usr/bin/openssl"  # Protected Ubuntu publisher, never search the workspace.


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


def verified_manifest(folder, names):
    require(not folder.is_symlink() and {p.name for p in folder.iterdir()} == names | {SUMS},
            "Unexpected or missing release files")
    path = folder / SUMS
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size < 4096,
            "Invalid release manifest")
    # Hash the same bytes we compare, including the final LF.
    manifest = path.read_bytes()
    require(manifest == sums(folder, names), "Asset SHA-256 mismatch")
    return manifest


def verify(folder, names):
    return hashlib.sha256(verified_manifest(folder, names)).hexdigest()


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


def git_blob_sha(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def bytes_at(path, sha):
    data = api(f"contents/{path}?ref={sha}")
    blob_sha = data.get("sha", "")
    require(data.get("type") == "file" and isinstance(data.get("size"), int)
            and re.fullmatch("[0-9a-f]{40}", blob_sha), "Invalid release metadata")
    blob = api(f"git/blobs/{blob_sha}")
    require(blob.get("encoding") == "base64" and blob.get("sha") == blob_sha,
            "Invalid release blob")
    raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    require(len(raw) == data["size"] and git_blob_sha(raw) == blob_sha,
            "Corrupted release blob")
    return raw


def text_at(path, sha):
    return bytes_at(path, sha).decode("utf-8")


def check_tag(tag, sha):
    obj = api("git/ref/tags/" + tag)["object"]
    annotation = None
    if obj["type"] == "tag":
        annotation = api("git/tags/" + obj["sha"])
        obj = annotation["object"]
    require(obj["type"] == "commit" and obj["sha"] == sha, "Tag moved since CI started")
    if MACOS_DISTRIBUTION == "developer-id":
        # The protected signing job produces the notarized bytes on the tag.
        return None
    require(MACOS_DISTRIBUTION == "local" and annotation and annotation["tag"] == tag,
            "Local distribution requires an annotated candidate tag")
    match = re.fullmatch(rf"JetClash {re.escape(tag)}\n\nCandidate-Run: ([1-9][0-9]*)\n"
                         r"Candidate-Artifact: ([1-9][0-9]*)\nManifest-SHA256: ([0-9a-f]{64})\n?",
                         annotation["message"])
    require(match, "Invalid candidate tag annotation")
    return match.groups()


def candidate_source(run, artifact, sha, *, get=None):
    """Only one fresh, complete candidate run from the exact source being released."""
    if get is None:
        get = api
    require(re.fullmatch("[1-9][0-9]*", run) and re.fullmatch("[1-9][0-9]*", artifact)
            and re.fullmatch("[0-9a-f]{40}", sha), "Invalid candidate identity")
    info = get(f"actions/runs/{run}")
    branch = info["head_branch"]
    require(info["id"] == int(run) and info["workflow_id"] == WORKFLOW_ID
            and info["path"] == ".github/workflows/ci.yml" and info["event"] == "workflow_dispatch"
            and info["repository"]["id"] == info["head_repository"]["id"] == REPO_ID
            and branch in ("main", "feat/authorized-tun") and info["head_sha"] == sha
            and info["status"] == "completed" and info["conclusion"] == "success"
            and info["run_attempt"] == 1, "Expected a successful candidate run on the tagged commit")
    # A successful check/package/assemble run is insufficient. Require the four
    # actual guests, including a separate Windows window test, in this attempt.
    builders = {
        "aarch64-apple-darwin": "macos-15",
        "x86_64-apple-darwin": "macos-15-intel",
        "x86_64-pc-windows-msvc": "windows-2025",
        "x86_64-unknown-linux-gnu": "ubuntu-24.04",
    }
    jobs = get(f"actions/runs/{run}/attempts/1/jobs?per_page=100")
    expected = {"checks": "ubuntu-24.04", "assemble": "ubuntu-24.04",
                "candidate (window, x86_64-pc-windows-msvc)": "windows-2025"}
    for target, runner in builders.items():
        expected[f"native ({runner}, {target})"] = runner
        if runner != "ubuntu-24.04":
            expected[f"candidate (installed, {target})"] = runner
    require(jobs["total_count"] == len(jobs["jobs"]), "Incomplete candidate job list")
    seen = set()
    for job in jobs["jobs"]:
        name = job["name"]
        if name in expected:
            require(name not in seen and job["run_id"] == int(run) and job["run_attempt"] == 1
                    and job["head_sha"] == sha and job["head_branch"] == branch
                    and job["status"] == "completed" and job["conclusion"] == "success"
                    and job["labels"] == [expected[name]], "Invalid candidate job")
            seen.add(name)
    require(seen == expected.keys(), "Missing candidate jobs")
    item = get(f"actions/artifacts/{artifact}")
    source = item["workflow_run"]
    require(item["id"] == int(artifact) and item["name"] == "JetClash-release-1"
            and item["expired"] is False and item["size_in_bytes"] > 0
            and re.fullmatch("sha256:[0-9a-f]{64}", item["digest"])
            and source["id"] == int(run) and source["head_sha"] == sha
            and source["head_branch"] == branch
            and source["repository_id"] == source["head_repository_id"] == REPO_ID,
            "Expected the original, unexpired candidate artifact")
    return item["digest"]


def select_candidate():
    release_push()
    require(MACOS_DISTRIBUTION == "local", "Cannot promote a local build for notarization")
    sha = os.environ["GITHUB_SHA"]
    tag = version_tag(Path("Cargo.toml").read_text("utf-8"), os.environ["GITHUB_REF"])
    candidate_outputs(sha, *check_tag(tag, sha))


def select_service_candidate():
    """Read-only selection for a separate, explicitly dispatched VM test."""
    require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_REPOSITORY") == REPO
            and os.environ.get("GITHUB_REF") in ("refs/heads/main", "refs/heads/feat/authorized-tun")
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("SERVICE_SCOPE") in ("service", "adapter", "resolver", "desktop", "takeover"),
            "Expected a manual service test on a disposable VM")
    match = re.fullmatch(r"([1-9][0-9]*):([1-9][0-9]*):([0-9a-f]{64})", os.environ.get("SERVICE_CANDIDATE", ""))
    require(match, "Expected candidate run:artifact:manifest-sha256")
    candidate_outputs(os.environ["GITHUB_SHA"], *match.groups())


def candidate_outputs(sha, run, artifact, manifest):
    archive = candidate_source(run, artifact, sha)
    print(f"Verified candidate run {run}, artifact {artifact}, {archive}, manifest {manifest}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"run={run}\nartifact={artifact}\nmanifest={manifest}", file=out)


def release_assembly(incoming, output):
    ref = os.environ["GITHUB_REF"]
    expected = os.environ.get("CANDIDATE_MANIFEST")
    if ref.startswith("refs/tags/") and macos_distribution(ref) == "local":
        # Never rebuild, regenerate a manifest, or fall back to native uploads.
        checksum = verify(output, ASSETS)
        require(checksum == expected, "Candidate manifest differs from the approved tag")
        return checksum
    require(not expected, "Unexpected promotion outside a local release tag")
    return assemble(incoming, output)


def check_publication_source(tag, sha):
    main = api("git/ref/heads/main")["object"]
    require(main["type"] == "commit" and main["sha"] == sha, "Main moved since checkout")
    selected = check_tag(tag, sha)
    for suffix in COMPANIONS:
        require(check_tag(tag + suffix, sha) == selected, suffix[1:].title() + " tag candidate changed")
    if selected is not None:
        require(selected == (os.environ.get("CANDIDATE_RUN"), os.environ.get("CANDIDATE_ARTIFACT"),
                             os.environ["MANIFEST_SHA256"]), "Candidate changed since verification")
        # Approval can wait for days. Do not publish a cached copy after the
        # original run has been rerun or its artifact has expired or disappeared.
        candidate_source(selected[0], selected[1], sha)


def check_new_release(tag, sha):
    # Never reuse or edit an existing release, even a partially uploaded draft.
    page = 1
    tags = {tag} | {tag + suffix for suffix in COMPANIONS}
    while True:
        releases = api(f"releases?per_page=100&page={page}")
        require(all(r["tag_name"] not in tags for r in releases), "Release or draft already exists")
        if len(releases) < 100:
            break
        page += 1
    check_publication_source(tag, sha)


def new_draft(tag, sha, notes):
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


def openssl(*args, stdin=b""):
    # Pass key material only over stdin. Neither credential belongs in the
    # child environment, command line, diagnostics or temporary files.
    result = subprocess.run([OPENSSL, *args], input=stdin, env={}, capture_output=True)
    require(result.returncode == 0, "OpenSSL update signing or verification failed")
    return result.stdout


def sign_manifest(work, tag, manifest, public, encoded):
    require(len(public) == 32, "Invalid tagged update public key")
    require(re.fullmatch("[A-Za-z0-9+/]{64}", encoded), "Missing or invalid update signing key")
    private = base64.b64decode(encoded, validate=True)
    # RFC 8410: canonical PKCS#8 with a 32-byte seed, and matching Ed25519 SPKI.
    require(private.startswith(bytes.fromhex("302e020100300506032b657004220420")),
            "Expected Ed25519 PKCS#8 update signing key")
    require(openssl("version").startswith((b"OpenSSL 3.", b"OpenSSL 4.")), "Expected OpenSSL 3+")
    spki = bytes.fromhex("302a300506032b6570032100") + public
    require(openssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", stdin=private) == spki,
            "Update signing key differs from tagged public key")
    message = work / "message"
    with message.open("xb") as stream:
        stream.write(b"JetClash update v1\n" + tag.encode("ascii") + b"\n" + manifest)
    options = ("-rawin", "-in", str(message), "-keyform", "DER", "-inkey", "/dev/stdin")
    signature = openssl("pkeyutl", "-sign", *options, stdin=private)
    require(len(signature) == 64, "Invalid update signature length")
    path = work / SIGNATURE
    with path.open("xb") as stream:
        stream.write(signature)
    openssl("pkeyutl", "-verify", "-pubin", *options, "-sigfile", str(path), stdin=spki)
    return signature


def prepare_distribution(work, tag, names, approved, public, encoded):
    """Sign only complete original lines from the already approved manifest."""
    work.mkdir()
    manifest = b"".join(approved[name][0] for name in sorted(names))
    (work / SUMS).write_bytes(manifest)
    sign_manifest(work, tag, manifest, public, encoded)
    expected = {name: approved[name][1] for name in names}
    for name in (SUMS, SIGNATURE):
        path = work / name
        expected[name] = (path.stat().st_size, "sha256:" + digest(path))
    return expected


def publish(folder):
    release_push()
    ref, sha = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    manifest = verified_manifest(folder, ASSETS)
    checksum = hashlib.sha256(manifest).hexdigest()
    require(checksum == os.environ["MANIFEST_SHA256"], "Manifest changed in transit")
    require(text_at("scripts/release-assets.py", sha).encode("utf-8") == Path(__file__).read_bytes(),
            "Publisher differs from tested tag")
    tag = version_tag(text_at("Cargo.toml", sha), ref)
    notes = text_at(f"docs/releases/{tag}.md", sha)
    require(notes.strip(), "Empty release notes")
    # Bind the remote inventory to the exact digests we are about to sign.
    approved = {}
    for line in manifest.splitlines(keepends=True):
        hexdigest, name = line.decode("ascii").removesuffix("\n").split("  ", 1)
        path = folder / name
        require(digest(path) == hexdigest, "Asset changed before signing")
        approved[name] = (line, (path.stat().st_size, "sha256:" + hexdigest))
    covered = PRIMARY_ASSETS.copy()
    for names in COMPANIONS.values():
        require(covered & names == SOURCES, "Overlapping release downloads")
        covered.update(names)
    require(covered == approved.keys(), "Invalid distribution split")
    public = bytes_at("crates/update-key.bin", sha)
    check_new_release(tag, sha)
    distributions = {tag + suffix: names for suffix, names in COMPANIONS.items()}
    distributions[tag] = PRIMARY_ASSETS
    drafts = {}
    with tempfile.TemporaryDirectory() as tmp:
        encoded = os.environ.pop("JETCLASH_UPDATE_KEY", "")
        inventories = {
            version: prepare_distribution(Path(tmp) / version, version, names, approved, public, encoded)
            for version, names in distributions.items()
        }
        del encoded
        for version, expected in inventories.items():
            release = new_draft(version, sha, notes)
            drafts[version] = release
            for name in sorted(expected):
                path = (Path(tmp) / version if name in (SUMS, SIGNATURE) else folder) / name
                api(f"{release}/assets?name={name}", "POST", upload=path)
    check_publication_source(tag, sha)
    # Verify all drafts before publishing any. Publish the numeric feed last.
    for version, release in drafts.items():
        check_draft(api(release), version, inventories[version])
    for version, release in drafts.items():
        result = api(release, "PATCH", payload={"draft": False,
                     "make_latest": "true" if version == tag else "false"})
        require(not result["draft"] and not result["prerelease"] and result["tag_name"] == version,
                "Release did not publish")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=["check", "stage", "select-candidate", "select-service-candidate",
                                         "assemble", "publish"])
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
    elif task == "select-candidate":
        select_candidate()
    elif task == "select-service-candidate":
        select_service_candidate()
    elif task == "assemble":
        checksum = release_assembly(Path("incoming"), Path("release"))
        print(f"{SUMS} SHA-256: {checksum}")
        print((Path("release") / SUMS).read_text("ascii"), end="")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("manifest=" + checksum, file=out)
    else:
        publish(Path("release"))


if __name__ == "__main__":
    main()
