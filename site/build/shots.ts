/** The window each screenshot is taken in, in CSS pixels. The files hold twice as many. Phones get their own picture. */
export const WINDOWS = {
  map: { wide: { width: 1360, height: 830 }, narrow: { width: 390, height: 560 }, schemes: ['light', 'dark'] },
  failure: { wide: { width: 1500, height: 860 }, narrow: { width: 390, height: 700 }, schemes: ['light', 'dark'] },
  access: { wide: { width: 1100, height: 760 }, narrow: { width: 390, height: 640 }, schemes: ['light', 'dark'] },
  // The report is made to be printed, so it has one look.
  evidence: { wide: { width: 1120, height: 1000 }, narrow: { width: 390, height: 640 }, schemes: ['light'] },
  drift: { wide: { width: 1040, height: 720 }, narrow: { width: 390, height: 640 }, schemes: ['light', 'dark'] },
} as const;

export type Shot = keyof typeof WINDOWS;
export type Scheme = 'light' | 'dark';
