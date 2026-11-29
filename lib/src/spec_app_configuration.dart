part of 'spec.dart';

class HomeSeedFormatException extends FormatException {
  const HomeSeedFormatException._(String reason)
    : super('invalid appConfiguration.shell.home: $reason');
}

void validateAppConfiguration(Json c) {
  final b = c['appConfiguration'] as Json;
  const common = {
    'commonSnapshotDigest',
    'configurationRevision',
    'dependencyFeatures',
    'digests',
    'explicitEnabledFeatures',
    'identity',
    'permissions',
    'resolvedFeatures',
    'shell',
    'signing',
    'targetFacts',
    'targets',
  };
  final appearance = b.containsKey('appearance');
  keys(b, {
    ...common,
    ...(appearance ? {'appearance'} : {'bindings', 'themes'}),
  }, exact: true);
  require(
    b['configurationRevision'] is int &&
        b['configurationRevision'] >= 1 &&
        matches(b['commonSnapshotDigest'], shaPattern),
    'invalid configuration revision or digest',
  );
  final explicit = features(b['explicitEnabledFeatures']).toSet(),
      dependency = features(b['dependencyFeatures']).toSet(),
      resolved = features(b['resolvedFeatures']);
  final resolvedSet = resolved.toSet();
  require(
    explicit.intersection(dependency).isEmpty &&
        explicit.union(dependency).containsAll(resolved) &&
        resolvedSet.containsAll(explicit.union(dependency)),
    'invalid feature closure',
  );
  if (appearance) {
    validateAppearance(b['appearance'] as Json, resolved);
  } else {
    Map<String, Json> records(dynamic values) {
      final result = <String, Json>{};
      for (final v in values as List) {
        require(
          v is Map<String, dynamic> &&
              v['featureKey'] is String &&
              !result.containsKey(v['featureKey']),
          'invalid feature record',
        );
        result[v['featureKey'] as String] = v as Json;
      }
      require(
        result.keys.toSet().containsAll(resolved) &&
            resolved.toSet().containsAll(result.keys),
        'missing feature record',
      );
      return result;
    }

    final bindings = records(b['bindings']), themes = records(b['themes']);
    for (final key in resolved) {
      final binding = bindings[key]!, theme = themes[key]!;
      require(
        matches(binding['presentationKey'], r'[A-Z][A-Z0-9_]{0,79}') &&
            binding['presentationKey'] == theme['presentationKey'] &&
            binding['themeDigest'] == theme['digest'] &&
            same(binding['theme'], theme) &&
            matches(theme['digest'], shaPattern),
        'theme binding mismatch',
      );
      require(
        (theme['kind'] == 'builtinDefault' || theme['tokens'] is Map) &&
            theme['assets'] is List,
        'invalid managed theme',
      );
    }
  }
  require(b['shell'] is Json, 'invalid appConfiguration.shell');
  final shell = b['shell'] as Json;
  final hasHome = shell.containsKey('home');
  keys(shell, {
    'appBar',
    'personalCenter',
    'startupFeature',
    if (hasHome) 'home',
  }, exact: true);
  if (hasHome) {
    try {
      _validateHomeSeed(shell['home'], resolvedSet);
    } on FormatException catch (error) {
      throw HomeSeedFormatException._(error.message);
    }
  }
  require(!forbidden(b), 'secret entered build spec');
  List<Json> items(dynamic list) {
    final seen = <String>{}, orders = <int>{};
    return (list as List).map((value) {
      final item = value as Json;
      keys(item, {'featureKey', 'label', 'order', 'visible'}, exact: true);
      require(
        resolved.contains(item['featureKey']) &&
            seen.add(item['featureKey'] as String) &&
            item['order'] is int &&
            item['order'] >= 0 &&
            orders.add(item['order'] as int) &&
            item['label'] is String &&
            (item['label'] as String).trim().isNotEmpty &&
            item['visible'] is bool,
        'invalid shell item',
      );
      return item;
    }).toList();
  }

  final bar = items(shell['appBar'])
    ..sort((a, b) => (a['order'] as int).compareTo(b['order'] as int));
  final personal = items(shell['personalCenter']);
  require(
    resolved.contains('PERSONAL_CENTER') || personal.isEmpty,
    'disabled personal center',
  );
  final visible = bar.where((i) => i['visible'] == true);
  require(
    visible.isNotEmpty &&
        resolved.contains(shell['startupFeature']) &&
        visible.first['featureKey'] == shell['startupFeature'],
    'invalid startup feature',
  );
  final digests = b['digests'] as Json;
  keys(digests, {'capability', 'catalog', 'resource', 'source'}, exact: true);
  require(
    digests.values.every((v) => matches(v, shaPattern)) &&
        b['identity']['platform'] == c['platform'] &&
        same(b['targets'], c['targets']),
    'invalid configuration digest or target',
  );
}

void _validateHomeSeed(Object? value, Set<String> resolvedFeatures) {
  require(value is Json, 'expected an object');
  final home = value as Json;
  keys(home, const {'configured', 'revision', 'items'}, exact: true);
  require(home['configured'] is bool, 'configured must be a boolean');
  final revision = home['revision'];
  require(
    revision is int && revision >= 0,
    'revision must be a non-negative integer',
  );
  final items = home['items'];
  require(items is List, 'items must be an array');

  const optionalStrings = {'id', 'entryKey', 'modeTag', 'label'};
  const excludedFeatures = {
    'HOME',
    'AUTH',
    'APP_BAR',
    'BANNER',
    'PRINT_PREVIEW',
  };
  final controlCharacters = RegExp(r'[\x00-\x1f\x7f-\x9f]');
  for (final value in items as List) {
    require(value is Json, 'each item must be an object');
    final item = value as Json;
    keys(item, const {'featureKey', 'tier', 'sortOrder', ...optionalStrings});
    final featureKey = item['featureKey'];
    require(
      featureKey is String &&
          featureKey == featureKey.trim() &&
          matches(featureKey, _featureKeyPattern),
      'item featureKey must be an uppercase ASCII identifier',
    );
    require(
      !excludedFeatures.contains(featureKey),
      'item featureKey is reserved for the shell',
    );
    require(
      resolvedFeatures.contains(featureKey),
      'item featureKey must be in resolvedFeatures',
    );
    final tier = item['tier'];
    require(
      tier is String && (tier == 'primary' || tier == 'secondary'),
      'item tier must be primary or secondary',
    );
    require(item['sortOrder'] is int, 'item sortOrder must be an integer');
    for (final key in optionalStrings) {
      if (!item.containsKey(key)) continue;
      final text = item[key];
      require(
        text is String &&
            text.length <= 256 &&
            !controlCharacters.hasMatch(text),
        'item $key must be a string of at most 256 code units without control characters',
      );
    }
  }
}

void validateAppearance(Json a, List<String> resolved) {
  keys(a, {
    'contractVersion',
    'defaultPresentationKey',
    'presentations',
  }, exact: true);
  require(
    a['contractVersion'] == 1 &&
        matches(a['defaultPresentationKey'], r'[A-Z][A-Z0-9_]{0,79}'),
    'invalid appearance',
  );
  final presentations = a['presentations'] as List;
  require(presentations.isNotEmpty, 'empty appearance');
  final seen = <String>{}, namespaces = <String>{};
  int? previousOrder;
  String? previousKey;
  for (final raw in presentations) {
    final p = raw as Json;
    keys(p, {
      'presentationKey',
      'styleKey',
      'name',
      'order',
      'directoryRevision',
      'featureKeys',
      'defaultThemeKey',
      'themes',
    }, exact: true);
    final key = p['presentationKey'] as String;
    require(
      matches(key, r'[A-Z][A-Z0-9_]{0,79}') &&
          seen.add(key) &&
          p['styleKey'] is String &&
          (p['styleKey'] as String).isNotEmpty &&
          p['name'] is String &&
          (p['name'] as String).trim().isNotEmpty &&
          p['directoryRevision'] is int &&
          p['directoryRevision'] >= 1 &&
          p['order'] is int,
      'invalid appearance presentation',
    );
    final order = p['order'] as int;
    require(
      previousOrder == null ||
          order > previousOrder ||
          (order == previousOrder && unicodeCompare(key, previousKey!) > 0),
      'unstable presentation order',
    );
    previousOrder = order;
    previousKey = key;
    require(
      same(features(p['featureKeys']), resolved),
      'appearance feature closure mismatch',
    );
    final themeKeys = <String>{};
    final themes = p['themes'] as List;
    require(themes.isNotEmpty, 'empty themes');
    for (final raw in themes) {
      final theme = raw as Json;
      final themeKey = theme['key'];
      require(
        !theme.containsKey('featureKey') &&
            theme['presentationKey'] == key &&
            theme['assets'] is List &&
            themeKey is String &&
            themeKey.isNotEmpty &&
            themeKeys.add(themeKey),
        'invalid appearance theme',
      );
      final kind = theme['kind'];
      require(
        ['builtinDefault', 'managed'].contains(kind) &&
            (kind != 'managed' ||
                (theme['styleKey'] == p['styleKey'] && theme['tokens'] is Map)),
        'invalid managed theme',
      );
      final namespace = theme['assetNamespace'];
      final expected = kind == 'builtinDefault'
          ? key.toLowerCase()
          : 'managed/${key.toLowerCase()}/$themeKey';
      require(
        (namespace == expected ||
                (kind == 'managed' && namespace == themeKey)) &&
            namespace is String &&
            namespaces.add(namespace),
        'invalid theme namespace',
      );
      require(
        (theme['assets'] as List).every(
          (asset) =>
              asset is Map &&
              asset['path'] is String &&
              (asset['path'] as String).contains('/assets/themes/$namespace/'),
        ),
        'invalid theme asset path',
      );
      final content = {...theme}..remove('digest');
      require(
        matches(theme['digest'], shaPattern) &&
            hashJson(content) == theme['digest'],
        'theme digest mismatch',
      );
    }
    require(
      themeKeys.contains(p['defaultThemeKey']),
      'unavailable default theme',
    );
  }
  require(
    seen.contains(a['defaultPresentationKey']),
    'unavailable default presentation',
  );
}
