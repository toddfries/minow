# Model note

Not architecture and not the build plan. That is `PLAN.md`.
This file records which model to point at Perl, imsg, and libstash.

## User

run 'grok-test models' and determine which one(s) would be best suited for working on a perl project with complex logic message passing forked processes linked with c to serve s3.

## Assistant

I'll run `grok-test models` and match the listed models against this project's shape: Perl daemons, imsg between forked processes, and a C library on the S3 path.

## Tools

- Execute: grok-test models (List grok-test available models)

## Assistant

The model list is just slugs. I'll look up what each family actually is so the recommendation matches Perl, imsg, and the C/S3 boundary rather than the names.

## Tools

- Execute: grok-test --help 2>&1; echo '---'; grok-test models --help 2>&1; echo '---'; man grok-test 2>&1 | head -5; ls ~/.grok/docs/user-guide/ 2>/dev/null | head -80 (Find grok-test model documentation)
- Search: or-inkling|code1-580|grok-4\.7-build-fast|model slug
- Search: inkling|lagunas|nexpro|lingfin|or-ultra|build-fast|code1
- Read: /home/todd/.grok/docs/user-guide/11-custom-models.md (1-200)
- WebSearch: grok-4.7-build-fast code1-580-or-lagunas openrouter model aliases inkling lagunas
- WebSearch: "or-inkling" OR "or-lagunas" OR "or-nexpro" grok model
- Search: or-inkling|or-lagunas|lingfin|nexpro
- Execute: find ~/.grok -name '*model*' -o -name '*catalog*' 2>/dev/null | head -80; echo '---'; ls ~/.grok 2>/dev/null (Locate local model catalog metadata)
- Execute: python3 -c '
import json
p="/home/todd/.grok/models_cache.json"
with open(p) as f:
    d=json.load(f)
print(type(d), d.keys() if isinstance(d, dict) else len(d))
' (Inspect models cache JSON shape)
- Execute: python3 << 'PY'
import json
with open("/home/todd/.grok/models_cache.json") as f:
    d=json.load(f)
models=d["models"]
print("count", len(models), "type", type(models))
if isinstance(models, dict):
    k=next(iter(models))
    print("sample key", k)
    print(json.dumps(models[k], indent=2)[:2000])
elif isinstance(models, list):
    print(json.dumps(models[0], indent=2)[:2500])
    print("--- keys", models[0].keys() if isinstance(models[0], dict) else type(models[0]))
PY (Print one cached model record)
- Execute: python3 << 'PY'
import json
with open("/home/todd/.grok/models_cache.json") as f:
    d=json.load(f)
print("fetched", d.get("fetched_at"), "origin", d.get("origin"), "ver", d.get("grok_version"))
for k,v in d["models"].items():
    info=v.get("info",{})
    print(f"{k}: family={info.get('model_family')} ctx={info.get('context_window')} agent={info.get('agent_type')} desc={info.get('description')!r} model={info.get('model')}")
PY
echo '--- config model sections ---'
rg -n '^\[model|^\[models|default' ~/.grok/config.toml | head -40
echo '--- settings cache head ---'
python3 -c '
import json
p="/home/todd/.grok/settings_cache.json"
with open(p) as f:
    d=json.load(f)
print(type(d), list(d)[:30] if isinstance(d, dict) else "")
' (Summarize cached models and config)
- Read: /home/todd/.grok/config.toml
- Search: ceo2-520-or-ultra|or-lagunas|lingfin
- Execute: rg -l 'or-lagunas|ceo1-540' ~/.grok --glob '!sessions/**' --glob '!logs/**' --glob '!memory/**' 2>/dev/null | head -40 (Find files defining OpenRouter model aliases)
- Execute: which grok-test grok; file $(which grok-test); echo '--- inspect ---'; grok-test inspect 2>&1 | head -200 (Inspect grok-test binary and config discovery)
- Execute: wc -l /etc/grok/managed_config.toml; rg -n '^\[' /etc/grok/managed_config.toml | head -120 (List managed config sections)
- Execute: python3 << 'PY'
import re
text=open("/etc/grok/managed_config.toml").read()
# crude split on [model.
parts=re.split(r'\n(?=\[model\.)', text)
print("parts", len(parts))
for p in parts:
    if not p.startswith("[model.") and "\n[model." not in p[:20]:
        # header
        if "[model." not in p:
            continue
    m=re.search(r'\[model\.(?:"([^"]+)"|([^\]]+))\]', p)
    if not m:
        continue
    name=m.group(1) or m.group(2)
    def field(k):
        mm=re.search(rf'(?m)^{k}\s*=\s*"(.*)"', p)
        if mm: return mm.group(1)
        mm=re.search(rf'(?m)^{k}\s*=\s*(\d+)', p)
        return mm.group(1) if mm else ""
    print(f"{name}\tmodel={field('model')}\tctx={field('context_window')}\tname={field('name')}\tdesc={field('description')}")
PY (Extract model ids and descriptions without secrets)

## User

see /etc/grok for other model definitions, continue

## Assistant

The alias list is only half the catalog. I'll read the rest of `/etc/grok` so the recommendation uses the actual model each slug points at.

## Tools

- Execute: ls -la /etc/grok; echo '---'; find /etc/grok -type f | head -80 (List all files under /etc/grok)
- Read: /etc/grok/managed_config.toml (1-90)
- Read: /etc/grok/managed_config.toml (461-532)

## Assistant

**Use `grok-4.7` with reasoning set to high, and xhigh when you change the imsg protocol or the C/Perl boundary.** Every other slug in `grok-test models` is a fraction of that tier, and the usual "best coder" pick is the wrong one for this tree.

`/etc/grok` only contains `managed_config.toml`. Its own scale is 1000 = Grok 4.6 xhigh. The free OpenRouter pack tops out at 580 for coding. The NVIDIA block tops out at 852. Grok 4.7 is the successor to that ceiling: 500k context, native tool calling in this harness, and configurable reasoning. `grok-4.7-build-fast` is the same model on faster hardware at twice the token price. Use it for compile-and-test laps, not for the hard turns. `grok-4.6` and `grok-4.5` are the previous generation.

This repo is a bad fit for a Terminal-Bench specialist. The work is Perl daemons, an imsg protocol across forked processes, and a C library on the S3 path. Those benches are mostly Python. A model that wins them will still invent framing, mix up parent and child lifetimes, or restyle the Perl.

### If you stay on the keys already configured

| Order | Slug | Upstream | Why |
|---|---|---|---|
| 1 | `nv-852-glm-5.3` | `z-ai/glm-5.3` on NVIDIA | Best non-Grok entry in your catalog. Artificial Analysis coding 74.8, agent 53.4 (level with the Grok 4.6 reference on that axis), 1M context. One session can hold parent, the four children, and the C headers. |
| 2 | `nv-841-kimi-k3` | `moonshotai/kimi-k3` | Highest coding index in the NVIDIA block (76.2), also ~1M. Prefer this when the protocol is already settled and the job is to implement it across the Perl files. Agent score is a bit under GLM (50.6 vs 53.4). |
| 3 | `code2-560-or-inkling` | `thinkingmachines/inkling:free` | Best free session model. Same weights as `tools1-620-or-inkling`: 1M context, best free tool-call numbers in the pack (MCP Atlas ~76 vs Ultra ~45), SWE-Verified ~78. The file notes the free route sometimes returns 403 on non-agent calls; inside this harness the calls are agent calls. |

`nv-796-glm-5.3-flash` is the cheaper GLM (score 796, coding 71.5). Fine for a contained edit once the design is fixed. Not the model to redesign message types.

### Free models, and what not to point at this tree

Your config default is `ceo2-520-or-ultra` (`nemotron-3-ultra:free`). Keep it for planning only. The same file says Ultra loses terminal and SWE-Pro to Laguna and wins on long-horizon debug, and that its tool-schema fidelity trails Inkling. The paid NIM id of those same weights, `nv-452-nemotron-3-ultra-550b-a55b`, is scored 452 in that file. Do not treat "CEO2" as the top of the catalog.

`code1-580-or-lagunas` (`poolside/laguna-s-2.1:free`) is the best free implement/test model (Terminal-Bench 2.1 ~70, SWE-Pro ~59), and the file also says it executes a plan better than it writes one. Use it only after the message layout is already specified. The free route is 262k, caps output at 32k, and often returns 429.

Leave these alone for this project:

- `or-free` rotates upstreams. The protocol will drift between turns.
- `fast*` and `see*` — speed and vision. Nothing here is a screenshot loop. `fast3-790-or-north` is a small-diff coder, not an architecture model.
- `lfm2` and `qwen35` — local 2.6B and 4B.
- `nv-3-deepseek-coder-6.7b-instruct`, `nv-679-deepseek-v4-flash-0731`, and the Nemotron Lightning slugs (`reason5`, `long3`).

A practical split: `grok-4.7` (or `nv-852-glm-5.3`) as the session model, `nv-841-kimi-k3` or `code1-580-or-lagunas` only to apply an already-written change, and a fast model only to read.