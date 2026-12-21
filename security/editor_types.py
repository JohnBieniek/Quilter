"""Export editor declarations only from the two reviewed, disposable containers."""

import json
from pathlib import Path
import re
import tempfile


# Read type declarations and the metadata used by TypeScript's module resolver.
# pnpm exposes direct packages at the top level and hoists transitive links below.
TYPESCRIPT = r"""
const fs = require("node:fs");
const path = require("node:path");
const files = {};
function collect(folder, prefix) {
  for (const item of fs.readdirSync(folder, {withFileTypes: true})) {
    const name = item.name, file = path.join(folder, name), key = prefix + name;
    if (item.isDirectory() && name !== "node_modules") collect(file, key + "/");
    if (!item.isFile()) continue;
    if (/\.d\.[cm]?ts$/.test(name)) files[key] = fs.readFileSync(file, "utf8");
    if (name === "package.json") {
      const metadata = JSON.parse(fs.readFileSync(file, "utf8"));
      const fields = ["name","version","type","types","typings","typesVersions","exports","imports","main"];
      files[key] = JSON.stringify(Object.fromEntries(fields.filter(k => k in metadata).map(k => [k,metadata[k]])));
    }
  }
}
function packages(dir, prefix = "") {
  for (const name of fs.readdirSync(dir)) {
    if (name.startsWith(".")) continue;
    const folder = path.join(dir, name);
    if (name.startsWith("@")) packages(folder, name + "/");
    else if (fs.statSync(folder).isDirectory()) collect(folder, prefix + name + "/");
  }
}
packages("node_modules/.pnpm/node_modules");
packages("node_modules");
process.stdout.write(JSON.stringify(files));
"""

# Keep signatures, re-exports, type annotations and classes without function bodies.
PYTHON = r"""
import ast, json, pathlib, sysconfig

class Signatures(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        node.body = [ast.Expr(ast.Constant(Ellipsis))]
        return node
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ImportFrom(self, node):
        for name in node.names:
            if name.name != "*" and not name.asname and node.module != "__future__":
                name.asname = name.name
        return node

base = pathlib.Path(sysconfig.get_path("purelib"))
files = {}
for package in ("flask", "werkzeug", "click", "itsdangerous", "markupsafe", "jinja2", "blinker"):
    for source in (base / package).rglob("*.py"):
        tree = Signatures().visit(ast.parse(source.read_text()))
        name = ".quilter-stubs/" + str(source.relative_to(base)) + "i"
        files[name] = ast.unparse(tree) + "\n"
print(json.dumps(files))
"""


def export(root, command, env, run):
    cache = root / "node_modules"
    marker = ".quilter-editor-types"
    if cache.is_symlink() or (cache.exists() and not (cache / marker).is_file()):
        raise RuntimeError("Existing node_modules is not a Quilter editor cache")
    cli = command + ["run", "--rm", "--no-deps", "--pull", "never", "-T"]
    run(cli + ["frontend", "node_modules/typescript/bin/tsc", "--noEmit"],
        env, capture=False, timeout=120)
    with tempfile.TemporaryDirectory(dir=root) as staging:
        output = Path(staging) / "types"
        for args, pattern in [
            (["frontend", "-e", TYPESCRIPT], r".+/(?:package\.json|[^/]+\.d\.[cm]?ts)"),
            (["backend", "/opt/venv/bin/python", "-I", "-c", PYTHON], r"\.quilter-stubs/.+\.pyi"),
        ]:
            files = json.loads(run(cli + args, env, timeout=120))
            for name, text in files.items():
                if (not re.fullmatch(pattern, name) or Path(name).is_absolute()
                        or ".." in Path(name).parts or "\\" in name):
                    raise ValueError("Unexpected editor file path")
                target = output / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            print(args[0], len(files), "editor files")
        for name in ("@types/react/index.d.ts", "@types/node/index.d.ts",
                     "@mui/material/index.d.ts", ".quilter-stubs/flask/__init__.pyi",
                     ".quilter-stubs/werkzeug/datastructures/__init__.pyi"):
            if not (output / name).is_file():
                raise RuntimeError("Missing editor declarations for " + name)
        manifest = sorted(str(p.relative_to(output)) for p in output.rglob("*") if p.is_file())
        (output / marker).write_text(json.dumps(manifest))
        if cache.exists():
            existing = sorted(str(p.relative_to(cache)) for p in cache.rglob("*")
                              if (p.is_file() or p.is_symlink()) and p != cache / marker)
            if existing != json.loads((cache / marker).read_text()):
                raise RuntimeError("Editor cache contains unexpected files")
            cache.rename(Path(staging) / "previous")
        output.rename(cache)
