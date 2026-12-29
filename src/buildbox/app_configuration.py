import re

from .core import digest, require

HASH = r"sha256:[0-9a-f]{64}"


def validate_app(config):
    app = config["appConfiguration"]
    fields = {
        "commonSnapshotDigest",
        "configurationRevision",
        "dependencyFeatures",
        "digests",
        "explicitEnabledFeatures",
        "identity",
        "permissions",
        "resolvedFeatures",
        "shell",
        "signing",
        "targetFacts",
        "targets",
    }
    fields.update({"appearance"} if "appearance" in app else {"bindings", "themes"})
    require(set(app) == fields, "invalid app configuration fields")
    require(
        app["configurationRevision"] >= 1 and re.fullmatch(HASH, app["commonSnapshotDigest"]),
        "invalid snapshot",
    )
    require(
        app["identity"]["platform"] == config["platform"] and app["targets"] == config["targets"],
        "wrong app scope",
    )
    require(
        set(app["digests"]) == {"catalog", "resource", "source", "capability"}
        and all(re.fullmatch(HASH, value) for value in app["digests"].values()),
        "invalid digests",
    )
    groups = []
    for key in ("explicitEnabledFeatures", "dependencyFeatures", "resolvedFeatures"):
        features = app[key]
        require(
            len(features) == len(set(features))
            and all(re.fullmatch("[A-Z][A-Z0-9_]{0,63}", feature) for feature in features),
            "invalid features",
        )
        groups.append(set(features))
    explicit, dependencies, resolved = groups
    require(not explicit & dependencies and explicit | dependencies == resolved, "invalid feature closure")
    shell = app["shell"]
    require(set(shell) - {"home"} == {"appBar", "personalCenter", "startupFeature"}, "invalid shell fields")
    for section in ("appBar", "personalCenter"):
        items = shell[section]
        require(
            len(items)
            == len({item["featureKey"] for item in items})
            == len({item["order"] for item in items}),
            "duplicate item",
        )
        for item in items:
            require(
                item["featureKey"] in resolved
                and item["label"].strip()
                and type(item["visible"]) is bool
                and type(item["order"]) is int
                and item["order"] >= 0,
                "invalid shell item",
            )
    visible = sorted((item for item in shell["appBar"] if item["visible"]), key=lambda item: item["order"])
    require(visible and visible[0]["featureKey"] == shell["startupFeature"], "invalid startup feature")
    require(not shell["personalCenter"] or "PERSONAL_CENTER" in resolved, "disabled personal center")
    if "home" in shell:
        home = shell["home"]
        require(
            set(home) == {"configured", "revision", "items"}
            and type(home["configured"]) is bool
            and type(home["revision"]) is int
            and home["revision"] >= 0
            and isinstance(home["items"], list),
            "invalid home",
        )
        for item in home["items"]:
            require(
                item["featureKey"] in resolved - {"HOME", "AUTH", "APP_BAR", "BANNER", "PRINT_PREVIEW"}
                and item["tier"] in ("primary", "secondary")
                and type(item["sortOrder"]) is int,
                "invalid home item",
            )
            for key in item.keys() - {"featureKey", "tier", "sortOrder"}:
                require(
                    key in {"id", "entryKey", "modeTag", "label"}
                    and len(item[key]) <= 256
                    and not re.search(r"[\x00-\x1f\x7f-\x9f]", item[key]),
                    "invalid home label",
                )
    if "appearance" not in app:
        themes = {theme["featureKey"]: theme for theme in app["themes"]}
        require(
            themes.keys() == resolved == {item["featureKey"] for item in app["bindings"]}, "missing theme"
        )
        for item in app["bindings"]:
            theme = themes[item["featureKey"]]
            require(
                item["theme"] == theme
                and theme["digest"] == item["themeDigest"]
                and item["presentationKey"] == theme["presentationKey"],
                "invalid theme binding",
            )
        return
    appearance = app["appearance"]
    presentations = appearance["presentations"]
    keys = {item["presentationKey"] for item in presentations}
    require(
        appearance["contractVersion"] == 1
        and appearance["defaultPresentationKey"] in keys
        and len(keys) == len(presentations)
        and presentations == sorted(presentations, key=lambda item: (item["order"], item["presentationKey"])),
        "invalid appearance",
    )
    namespaces = set()
    for item in presentations:
        key = item["presentationKey"]
        require(
            item["featureKeys"] == app["resolvedFeatures"]
            and item["defaultThemeKey"] in {theme["key"] for theme in item["themes"]},
            "invalid presentation",
        )
        for theme in item["themes"]:
            namespace = theme["assetNamespace"]
            allowed = {key.lower()}
            if theme["kind"] == "managed":
                require(
                    theme["styleKey"] == item["styleKey"] and isinstance(theme["tokens"], dict),
                    "invalid style",
                )
                allowed = {theme["key"], f"managed/{key.lower()}/{theme['key']}"}
            require(
                theme["kind"] in ("builtinDefault", "managed")
                and namespace in allowed
                and namespace not in namespaces
                and theme["presentationKey"] == key
                and "featureKey" not in theme
                and all(f"/assets/themes/{namespace}/" in asset["path"] for asset in theme["assets"]),
                "invalid theme",
            )
            namespaces.add(namespace)
            require(
                theme["digest"] == digest({name: value for name, value in theme.items() if name != "digest"}),
                "theme digest mismatch",
            )
