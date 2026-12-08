# Site review for PR #956

Rendered screenshots for [PR #956](https://github.com/matsumotory/ngx_mruby/pull/956), captured on 2026-12-08 from the committed site at `d88ce6ec7d74f3db393b80932b6c78336b883037` after incorporating #955.

This branch stores public visual review evidence only. It is not a deployment branch and is not intended to merge into `next`.

- Desktop: Chromium, 1440 × 900 and 2000 × 1100 CSS pixels.
- Mobile: WebKit, 402 × 874 CSS pixels.
- Full-page captures, both languages and themes, after fonts loaded.
- No browser chrome, local paths, private reference images or raw logs are included. PNG metadata contains only image dimensions and color-space data.
- The owner approved the screens and requested deployment on 2026-12-08; PR #956 records the acceptance and deployment checks.

## Japanese

| Width | Light | Dark |
|---|---|---|
| 1440 | [Full page](ja-1440-light.png) | [Full page](ja-1440-dark.png) |
| 2000 | [Full page](ja-2000-light.png) | [Full page](ja-2000-dark.png) |
| 402 | [Full page](ja-402-light.png) | [Full page](ja-402-dark.png) |

## English

| Width | Light | Dark |
|---|---|---|
| 1440 | [Full page](en-1440-light.png) | [Full page](en-1440-dark.png) |
| 2000 | [Full page](en-2000-light.png) | [Full page](en-2000-dark.png) |
| 402 | [Full page](en-402-light.png) | [Full page](en-402-dark.png) |

## Shared documentation layout

The Japanese installation guide was captured at `f643019c5b5869d2586aa08f4cef3841611554ed` with the same viewports and themes. The home is unchanged between that commit and the home capture commit above.

Desktop full-page images cover all 21653 CSS pixels. Mobile is 32448 CSS pixels tall and is split into three consecutive parts: 0–16000, 16000–32000 and 32000–32448. No content or footer is omitted.

| Width | Light first screen | Dark first screen |
|---|---|---|
| 1440 | [View](install-first-ja-1440-light.png) | [View](install-first-ja-1440-dark.png) |
| 2000 | [View](install-first-ja-2000-light.png) | [View](install-first-ja-2000-dark.png) |
| 402 | [View](install-first-ja-402-light.png) | [View](install-first-ja-402-dark.png) |

Full-page coverage:

- [install-ja-1440-dark.png](install-ja-1440-dark.png)
- [install-ja-1440-light.png](install-ja-1440-light.png)
- [install-ja-2000-dark.png](install-ja-2000-dark.png)
- [install-ja-2000-light.png](install-ja-2000-light.png)
- [install-ja-402-dark-part-1-of-3-y0-16000.png](install-ja-402-dark-part-1-of-3-y0-16000.png)
- [install-ja-402-dark-part-2-of-3-y16000-32000.png](install-ja-402-dark-part-2-of-3-y16000-32000.png)
- [install-ja-402-dark-part-3-of-3-y32000-32448.png](install-ja-402-dark-part-3-of-3-y32000-32448.png)
- [install-ja-402-light-part-1-of-3-y0-16000.png](install-ja-402-light-part-1-of-3-y0-16000.png)
- [install-ja-402-light-part-2-of-3-y16000-32000.png](install-ja-402-light-part-2-of-3-y16000-32000.png)
- [install-ja-402-light-part-3-of-3-y32000-32448.png](install-ja-402-light-part-3-of-3-y32000-32448.png)

## Final mobile search verification

Captured from clean source `04218579cea41d955d87dcb1e4fbf73a5beca7be` after the in-app browser acceptance exposed clipped search results and overlapping controls. Independent WebKit captures show the real Japanese query and results; the [review](https://github.com/matsumotory/ngx_mruby/pull/956#issuecomment-7511403661) records regression checks and the additional narrow-width acceptance. Metadata contains only dimensions and color space.

- [402 px light](final-search-ja-402-light.png)
- [402 px dark](final-search-ja-402-dark.png)
- [320 px light](final-search-ja-320-light.png)
