"""Compose files of public repositories as "From Git" would hand them to the reader of compose files.

prepare.py REPOSITORIES OUT: for each line `owner/name [file]` the repository's tree is fetched (no
content but what is needed), its compose file taken, and what a build of the repository would settle is
settled: an image stands where `build` stands, files that the repository has are there, and a service that
is only for developing runs as its Dockerfile ends. Prints one line for each repository.
"""

import concurrent.futures
import pathlib
import posixpath
import re
import subprocess
import sys
import tempfile

import yaml

NAMES = [
    "compose.prod.yaml", "compose.prod.yml", "docker-compose.prod.yml", "docker-compose.prod.yaml",
    "compose.production.yaml", "docker-compose.production.yml", "compose.yaml", "compose.yml",
    "docker-compose.yaml", "docker-compose.yml",
]
IMAGE = "docker.io/library/built-{}:1"
MOST = 256 << 10


class Loader(yaml.SafeLoader):
    """Tags such as `!reset` are read as what stands behind them."""


def behind(loader, _suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)


Loader.add_multi_constructor("!", behind)


def git(*args, cwd=None, text=True):
    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=240, check=False)
    if done.returncode:
        raise RuntimeError(done.stderr.decode(errors="replace").strip().splitlines()[-1:])
    return done.stdout.decode(errors="replace") if text else done.stdout


class Repository:
    def __init__(self, name, folder):
        self.folder = folder
        git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", f"https://github.com/{name}", folder)
        # Without their sizes: git would fetch each of them for that.
        listed = (line.split("\t", 1) for line in git("ls-tree", "-r", "-z", "HEAD", cwd=folder).split("\0") if line)
        self.files = {path for about, path in listed if about.split()[1] == "blob"}

    def read(self, path):
        return git("show", f"HEAD:{path}", cwd=self.folder)

    def size(self, path):
        return int(git("cat-file", "-s", f"HEAD:{path}", cwd=self.folder))

    def below(self, path):
        return [f for f in self.files if path in ("", ".") or f.startswith(path + "/")]


def local(source):
    """The path in the repository that a mount means, or None when it means something else."""
    source = re.sub(r"^\$\{?PWD\}?", ".", str(source))
    source = re.sub(r"^\$\{[A-Za-z_]+:?-(\.[^}]*)\}", r"\1", source)
    if not source.startswith("."):
        return None
    path = posixpath.normpath(source)
    return None if path.startswith("..") else path


def parts(volume):
    """Source, target and whether it is read-only, of a volume in either form."""
    if isinstance(volume, dict):
        return volume.get("source"), volume.get("target"), bool(volume.get("read_only"))
    bits = re.split(r":(?![-?+])(?![^{}]*\})", str(volume))
    if len(bits) == 1:
        return None, bits[0], False
    return bits[0], bits[1], len(bits) > 2 and "ro" in bits[2].split(",")


def prepare(name, file, out):
    with tempfile.TemporaryDirectory() as folder:
        repository = Repository(name, folder)
        file = file or next((n for n in NAMES if n in repository.files), None)
        if file is None or file not in repository.files:
            return f"{name}: no compose file"
        base = posixpath.dirname(file)
        document = yaml.load(repository.read(file), Loader=Loader) or {}
        services = {n: s for n, s in (document.get("services") or {}).items() if isinstance(s, dict)}
        built = {n: s for n, s in services.items() if s.get("build") is not None}
        if not built:
            return f"{name}: {file} builds nothing"
        told, images = [], {}
        document.pop("version", None)
        # Networks of somebody's own proxy are not here.
        document["networks"] = {
            n: None for n, w in (document.get("networks") or {}).items() if not (isinstance(w, dict) and w.get("external"))
        }
        given = document.setdefault("configs", {}) or {}
        document["configs"] = given
        for service, spec in list(services.items()):
            if re.search(r"(^|/)traefik(:|$)", str(spec.get("image", ""))):
                del document["services"][service]
                told.append(f"without {service}")
                for other in services.values():
                    after = other.get("depends_on")
                    if isinstance(after, dict):
                        after.pop(service, None)
                    elif isinstance(after, list) and service in after:
                        after.remove(service)
                continue
            if isinstance(spec.get("networks"), dict):
                spec["networks"] = {n: w for n, w in spec["networks"].items() if n in document["networks"] or n == "default"}
            elif isinstance(spec.get("networks"), list):
                spec["networks"] = [n for n in spec["networks"] if n in document["networks"] or n == "default"]
            code = []
            keep = []
            for volume in spec.get("volumes") or []:
                source, target, read_only = parts(volume)
                path = local(source) if source is not None else None
                if path is None:
                    keep.append(volume)
                    continue
                path = posixpath.normpath(posixpath.join(base, path))
                if path in repository.files:
                    if repository.size(path) > MOST:
                        told.append(f"{service}: {path} is too large")
                        keep.append(volume)
                        continue
                    key = "f-" + re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-")
                    given[key] = {"content": repository.read(path).replace("$", "$$")}
                    spec.setdefault("configs", [])
                    spec["configs"] = [*(spec["configs"] or []), {"source": key, "target": target}]
                    told.append(f"{service}: file {path}")
                elif repository.below(path):
                    below = repository.below(path)
                    if service in built and not read_only:
                        code.append((path, target))
                    elif len(below) <= 64 and sum(map(repository.size, below)) <= (1 << 20):
                        for one in below:
                            inside = posixpath.relpath(one, path)
                            key = "f-" + re.sub(r"[^a-z0-9]+", "-", one.lower()).strip("-")
                            given[key] = {"content": repository.read(one).replace("$", "$$")}
                            spec["configs"] = [
                                *(spec.get("configs") or []),
                                {"source": key, "target": posixpath.join(str(target), inside)},
                            ]
                        told.append(f"{service}: folder {path} ({len(below)} files)")
                    elif service in built:
                        code.append((path, target))
                    else:
                        told.append(f"{service}: folder {path} is too large ({len(below)} files)")
                        keep.append(volume)
                else:
                    # It is not in the repository: a disk, as in a file that stands alone.
                    keep.append(volume)
            if code:
                told.append(f"{service}: for developing")
                over = [str(target) for _, target in code]
                keep = [v for v in keep if not (parts(v)[0] is None and any(str(parts(v)[1]).startswith(t.rstrip("/") + "/") for t in over))]
                for key in ("command", "entrypoint"):
                    spec.pop(key, None)
            if keep:
                spec["volumes"] = keep
            else:
                spec.pop("volumes", None)
            if service in built:
                build = spec.pop("build")
                build = dict(build) if isinstance(build, dict) else {"context": build}
                if code:
                    build.pop("target", None)
                same = repr(sorted(build.items(), key=repr))
                number = images.setdefault(same, len(images) + 1)
                spec["image"] = IMAGE.format(number)
                context = str(build.get("context", "."))
                if re.match(r"^(https?:|git@|git:)", context):
                    told.append(f"{service}: builds from another repository")
                elif "dockerfile_inline" not in build:
                    where = posixpath.normpath(posixpath.join(base, context))
                    dockerfile = posixpath.normpath(posixpath.join(where, str(build.get("dockerfile", "Dockerfile"))))
                    if "$" not in dockerfile and dockerfile not in repository.files:
                        told.append(f"{service}: no {dockerfile}")
        for key in ("networks", "configs"):
            if not document.get(key):
                document.pop(key, None)
        target = out / name.replace("/", "__")
        target.mkdir(parents=True, exist_ok=True)
        (target / "docker-compose.yml").write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=10_000))
        several = f"{len(built)} built as {len(images)}"
        return f"{name}: {file}, {len(document['services'])} services, {several}; " + "; ".join(told[:12])


def safely(line, out):
    name, _, file = line.partition(" ")
    try:
        return prepare(name, file.strip() or None, out)
    except Exception as e:  # noqa: BLE001 - one repository does not stop the others
        return f"{name}: {type(e).__name__} {str(e)[:200]}"


def main():
    lines = [line.strip() for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.strip()]
    out = pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for told in pool.map(lambda line: safely(line, out), lines):
            print("REPOSITORY", told, flush=True)


main()
