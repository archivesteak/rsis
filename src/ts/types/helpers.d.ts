// ============================================================================
// Authoring Helper Functions (Ambient Globals & Named Module Exports)
// ============================================================================

declare global {
  /** Global ambient helper (also exported as a named export from `./rsis`). */
  function defineInstaller<
    const TLangStrings extends RsisLangStringsMap = RsisLangStringsMap,
    const TGlobalVars extends RsisStringMap = RsisStringMap,
  >(
    config: InstallerConfig<TLangStrings, TGlobalVars>,
  ): InstallerConfig<TLangStrings, TGlobalVars>;

  function defineSection<
    TLangKey extends string = string,
    TVars extends RsisStringMap = RsisStringMap,
  >(
    section: SectionConfig<TLangKey, TVars>,
  ): SectionConfig<TLangKey, TVars>;

  function definePage<
    TLangKey extends string = string,
    TVars extends RsisStringMap = RsisStringMap,
  >(
    page: UiPageConfig<TLangKey, TVars>,
  ): UiPageConfig<TLangKey, TVars>;

  /** Define a programmable wizard screen (declarative `controls` or imperative `ctx.nsDialogs` in `onCreate`). */
  function defineScreen<
    TLangKey extends string = string,
    TVars extends RsisStringMap = RsisStringMap,
  >(
    screen: ScreenConfig<TLangKey, TVars>,
  ): UiPageConfig<TLangKey, TVars>;

  function defineLanguage(language: LanguageConfig): LanguageConfig;
}

/** Define a strongly typed RSIS installer configuration with compile-time checked `langStrings` and `variables` keys. */
export function defineInstaller<
  const TLangStrings extends RsisLangStringsMap = RsisLangStringsMap,
  const TGlobalVars extends RsisStringMap = RsisStringMap,
>(
  config: InstallerConfig<TLangStrings, TGlobalVars>,
): InstallerConfig<TLangStrings, TGlobalVars>;

export function defineSection<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
>(
  section: SectionConfig<TLangKey, TVars>,
): SectionConfig<TLangKey, TVars>;

export function definePage<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
>(
  page: UiPageConfig<TLangKey, TVars>,
): UiPageConfig<TLangKey, TVars>;

/** Define a programmable wizard screen (declarative `controls` or imperative `ctx.nsDialogs` in `onCreate`). */
export function defineScreen<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
>(
  screen: ScreenConfig<TLangKey, TVars>,
): UiPageConfig<TLangKey, TVars>;

export function defineLanguage(language: LanguageConfig): LanguageConfig;
