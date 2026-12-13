# Collate Skills Registry

Curated code review & security audit skills registry for [Collate](https://github.com/DashingMonkey/collate) (**Settings → Review Skills → Developer Picks** / **设置 → 审查 Skill → 开发者精选**).

> Collate's built-in review engine runs strictly in **read-only mode**: it loads `SKILL.md` review guidelines into the model prompt and never executes bundled shell scripts or external commands.

## Repository Layout

```text
collate-skills/
├── registry.json                    # Official index fetched by Collate clients
├── schema/
│   └── registry.schema.json         # JSON Schema for registry entries
├── scripts/
│   └── validate-registry.mjs        # Strict schema & security validator
├── .github/
│   └── workflows/
│       └── validate.yml             # CI validation on PR & push
└── skills/                          # Optional Collate-hosted official review skills
```

## Contributing a Community Skill

Open a PR adding an entry to `registry.json` following these rules:

1. **Bilingual metadata**: Provide both `zh-CN` and `en` in `name` and `description`.
2. **Immutable commit pin**: Community skills (`tier: "community"`) must pin a full 40-character lowercase `commitSha` (and cannot use floating refs like `main` / `master` / `HEAD`).
3. **HTTPS bare repo URL**: `gitUrl` must be a bare `https://` URL without `.git`, `/tree/`, `/blob/`, query parameters, or credentials.
4. **Strict subpath**: `<subpath>/SKILL.md` (or root `SKILL.md`) must exist directly, be `<= 64 KiB`, and contain no symlinks.
5. **Controlled tags**: Use 1–5 tags from `security`, `performance`, `database`, `concurrency`, `architecture`, `testing`, `frontend`, `backend`, `rust`, `typescript`, `python`, `go`, `java`, `devops`.
6. **Validate locally**:

```bash
node scripts/validate-registry.mjs
```

## License

Registry metadata and tooling are licensed under the [MIT License](./LICENSE). Each indexed third-party skill remains under its own upstream license declared in `registry.json`.
