// Expressive Code's options for the site's code blocks
// (site/DESIGN.md, "Color and typography"). The themes are written from
// src/styles/tokens.css by scripts/lib/code-themes.mjs.
import { defineEcConfig, createRenderer } from 'astro-expressive-code';
import postcss from 'postcss';
import { pluginFramesTexts } from '@expressive-code/plugin-frames';
import { addClassName, getInlineStyles, setInlineStyles } from 'astro-expressive-code/hast';
pluginFramesTexts.addLocale('ja', { copyButtonTooltip: 'クリップボードにコピー', copyButtonCopied: 'コピーしました！' });
import { codeThemes } from './scripts/lib/code-themes.mjs';
import { codePresentation } from './src/lib/code-presentation.mjs';
import { applySiteUiThemeColors, createBlockLocale } from './scripts/lib/expressive-code-compat.mjs';

// The indent of a wrapped line as a class, not as an inline custom property.
// Expressive Code writes style="--ecIndent:Nch" on every line, and every
// token of the line inherited that custom property: switching the theme of
// /reference/ruby/ (689 lines) took 216 ms in Chromium with a CPU four times
// slower, 192 ms without the property. The class ec-indent-K, with K the
// indent capped at INDENT_CAP characters, takes the padding and the
// text-indent of src/styles/site.css; data-ec-indent keeps the indent for
// the checks.
const INDENT_CAP = 15;
const indentClasses = {
  name: 'Site indent classes',
  hooks: {
    postprocessRenderedLine: ({ renderData }) => {
      const styles = getInlineStyles(renderData.lineAst);
      const indent = styles.get('--ecIndent');
      if (!indent) return;
      const n = Number(indent.replace(/ch$/, ''));
      if (!Number.isInteger(n) || n < 1) throw new Error(`ec.config.mjs: an indent of ${indent}`);
      styles.delete('--ecIndent');
      if (styles.size) setInlineStyles(renderData.lineAst, styles);
      else delete renderData.lineAst.properties.style;
      addClassName(renderData.lineAst, `ec-indent-${Math.min(n, INDENT_CAP)}`);
      renderData.lineAst.properties.dataEcIndent = String(n);
    },
  },
};

// The hanging indent in characters of the code face, chosen on images of 1,
// 2 and 3 and on how often a continued line starts where another line of
// the same block starts its text (the examples indent by 2 and 4).
const HANGING = 3;

export default defineEcConfig({
  // Remove the library's unused effects before Astro hashes its stylesheet.
  // Zero-width markers alone would leave a one-sided border and the tab
  // gradients in the shipped CSS, even though the page overrides them.
  customCreateRenderer: async (options) => {
    const renderer = await createRenderer(options);
    const css = postcss.parse(renderer.baseStyles);
    css.walkDecls((decl) => {
      if (/^(border-(left|inline-start)|box-shadow|text-shadow)/.test(decl.prop)) decl.remove();
      else if (decl.value.includes('gradient(')) decl.value = 'var(--color-bg-tertiary)';
      else if (decl.prop === 'border-radius' && ['10px', '0.2rem'].includes(decl.value)) decl.value = '4px';
    });
    renderer.baseStyles = css.toString();
    return renderer;
  },
  themes: codeThemes(),
  // Keep the colors of the themes as written; scripts/contrast.py is
  // the gate for their contrast.
  minSyntaxHighlightingColorContrast: 0,
  // Draw the frame directly from the site tokens.
  ...{
    defaultLocale:'en',cascadeLayer:'site.components',
    customizeTheme: (theme) => {
      const result = applySiteUiThemeColors(theme);
      result.styleOverrides.textMarkers = {
        markBackground: 'var(--color-code-mark)',
        markBorderColor: 'transparent',
      };
      return result;
    },
    getBlockLocale: createBlockLocale(new URL('./src/content/docs/', import.meta.url)),
    plugins:[{name:'Site block classes',hooks:{postprocessRenderedBlock:({renderData})=>addClassName(renderData.blockAst,'not-content')}}, indentClasses, codePresentation],
  },
  // No terminal window (site/DESIGN.md, "Components and interactions"): every block is a code frame,
  // and a title such as nginx.conf is one flat row of text.
  // Wrapping is display-only: copy retains the exact unwrapped source.
  // A wrapped line continues HANGING characters right of where its own
  // text starts (preserveIndent plus hangingIndent), so that it does not
  // read as a new line; site.css caps the indent at half of the code area.
  // The sh and console blocks of the site are commands and scripts, not
  // terminal output, so they keep the indent too.
  defaultProps: { frame: 'code', wrap: true, preserveIndent: true, hangingIndent: HANGING },
  // Light is the base theme; dark applies under the OS setting
  // without JavaScript, and with data-theme="dark" only once the
  // theme script ran (site/DESIGN.md, "Color and typography", tokens.css).
  themeCssSelector: (theme) =>
    theme.type === 'dark' ? "[data-theme='dark'][data-theme-script]" : "[data-theme='light']",
  useDarkModeMediaQuery: true,
  styleOverrides: {
    borderWidth: '0px',
    borderColor: 'var(--color-border)',
    borderRadius: 'var(--radius-code)',
    codeBackground: 'var(--color-bg-tertiary)',
    codeFontFamily: 'var(--font-mono)',
    codeFontSize: 'var(--text-code)',
    codeLineHeight: 'var(--leading-code)',
    codePaddingBlock: 'var(--space-3)',
    codePaddingInline: 'var(--space-4)',
    uiFontFamily: 'var(--font-body)',
    uiFontSize: 'var(--text-nav)',
    uiLineHeight: 'var(--leading-nav)',
    uiPaddingBlock: 'var(--space-2)',
    uiPaddingInline: 'var(--space-4)',
    scrollbarThumbColor: 'var(--color-border-strong)',
    scrollbarThumbHoverColor: 'var(--color-text-muted)',
    focusBorder: 'var(--color-accent)',
    frames: {
      editorBackground: 'var(--color-bg-tertiary)',
      editorTabBarBackground: 'var(--color-bg-tertiary)',
      editorTabBarBorderColor: 'var(--color-border)',
      editorTabBarBorderBottomColor: 'var(--color-border)',
      editorActiveTabBackground: 'var(--color-bg-tertiary)',
      editorActiveTabForeground: 'var(--color-text-muted)',
      editorActiveTabBorderColor: 'transparent',
      editorActiveTabIndicatorTopColor: 'transparent',
      editorActiveTabIndicatorBottomColor: 'transparent',
      editorActiveTabIndicatorHeight: '0px',
      frameBoxShadowCssValue: 'none',
      inlineButtonBackground: 'var(--color-bg-primary)',
      inlineButtonForeground: 'var(--color-text-primary)',
      inlineButtonBorder: 'var(--color-border-strong)',
      inlineButtonBackgroundIdleOpacity: '1',
      inlineButtonBackgroundHoverOrFocusOpacity: '1',
      inlineButtonBackgroundActiveOpacity: '1',
      tooltipSuccessBackground: 'var(--color-text-primary)',
      tooltipSuccessForeground: 'var(--color-bg-primary)',
    },
    textMarkers: {
      lineDiffIndicatorMarginLeft:'0.25rem',defaultChroma:'45',backgroundOpacity:'60%',
      lineMarkerAccentWidth: '0',
      inlineMarkerBorderWidth: '0px',
      inlineMarkerBorderRadius: '0px',
      markBackground: 'var(--color-code-mark)',
      markBorderColor: 'var(--color-border-strong)',
    },
  },
  // Keep every line of a code block in the code. By default Expressive
  // Code takes a first comment that looks like a file name (such as
  // "#User-Agent: curl/7.29.0" in docs/class_and_method/README.md) out
  // of the code and shows it as the title of the frame.
  frames: { extractFileNameFromCode: false },
});
