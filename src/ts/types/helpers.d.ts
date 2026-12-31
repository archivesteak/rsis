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
    TLangKey extends string = never,
    TVars extends RsisStringMap = RsisStringMap,
    const TSection extends SectionConfig<TLangKey, TVars> = SectionConfig<TLangKey, TVars>,
  >(
    section: TSection,
  ): TSection;

  function definePage<
    TLangKey extends string = never,
    TVars extends RsisStringMap = RsisStringMap,
    const TPage extends UiPageConfig<TLangKey, TVars> = UiPageConfig<TLangKey, TVars>,
  >(
    page: TPage,
  ): TPage;

  /** Define a programmable wizard screen (declarative `controls`/`layout` or imperative `ctx.nsDialogs` in `onCreate`). */
  function defineScreen<
    TLangKey extends string = never,
    TVars extends RsisStringMap = RsisStringMap,
    const TScreen extends ScreenConfig<TLangKey, TVars> = ScreenConfig<TLangKey, TVars>,
  >(
    screen: TScreen,
  ): TScreen & {
    readonly kind: TScreen extends { readonly kind: infer K extends PageKind }
      ? K
      : "nativeCustom";
  };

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
  TLangKey extends string = never,
  TVars extends RsisStringMap = RsisStringMap,
  const TSection extends SectionConfig<TLangKey, TVars> = SectionConfig<TLangKey, TVars>,
>(
  section: TSection,
): TSection;

export function definePage<
  TLangKey extends string = never,
  TVars extends RsisStringMap = RsisStringMap,
  const TPage extends UiPageConfig<TLangKey, TVars> = UiPageConfig<TLangKey, TVars>,
>(
  page: TPage,
): TPage;

/** Define a programmable wizard screen (declarative `controls`/`layout` or imperative `ctx.nsDialogs` in `onCreate`). */
export function defineScreen<
  TLangKey extends string = never,
  TVars extends RsisStringMap = RsisStringMap,
  const TScreen extends ScreenConfig<TLangKey, TVars> = ScreenConfig<TLangKey, TVars>,
>(
  screen: TScreen,
): TScreen & {
  readonly kind: TScreen extends { readonly kind: infer K extends PageKind }
    ? K
    : "nativeCustom";
};

export function defineLanguage(language: LanguageConfig): LanguageConfig;
