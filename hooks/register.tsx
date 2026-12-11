import type { Register, ThemeSetArgs } from 'claude-code'

import { makeColors } from './make-colors.js'
import { SCENE } from './scene'

// A deep indigo night with moonlit periwinkle accents.
const { theme, problems } = makeColors({
  label: 'Moonlit Sky',
  only: 'dark',
  roles: { accent: '#7f8cff', danger: '#e0607a', success: '#5fbf8f', warning: '#e0b04f', pro: '#b48cff' },
  dark: {
    gray: {
      anchors: {
        'surface-0': '#0a0f2c',
        'surface-1': '#0f1536',
        'surface-2': '#141b40',
        'surface-3': '#19204a',
        'text-primary': '#e8ebff',
        'text-secondary': '#c0c6ea',
        'text-muted': '#9aa2cf',
      },
    },
  },
})

const LOOK: ThemeSetArgs = {
  colors: theme,
  backdrop: { scene: 'moonlit-sky', glass: { blur: 12, opacity: 0.55 } },
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    await $.command.register({
      name: 'moonlit',
      description: 'Turn on the Moonlit Sky theme and say whether this app can show it',
    })
    const unpainted = problems.find(line => line.startsWith("Desktop won't paint"))

    if (unpainted !== undefined) {
      $.ui.log(unpainted)
    }
    const set = await $.theme.set(LOOK)

    if (!set.isDrawn) {
      $.ui.status(set.reason)
    }

    return next(e)
  })

  on('ui.render', { component: 'Backdrop' }, ($, e, next) => {
    if (e.surface !== 'desktop' && e.surface !== 'mobile') {
      return next(e)
    }
    const { Svg } = $.ui.resolve(e)

    return <Svg source={SCENE} alt="An ASCII night sky with a crescent moon, drifting clouds and twinkling stars" isInteractive />
  })

  on('command.run', { command: 'moonlit' }, async $ => {
    const set = await $.theme.set(LOOK)

    if (set.isDrawn) {
      return { text: 'Moonlit Sky is on. You see it in the Claude desktop and mobile apps; a terminal or web page shows no theme.' }
    }
    return { text: `Moonlit Sky is on, but nothing here can draw it: ${set.reason}` }
  })
}
