// Runs before the page is drawn: hides the developer view until user-mode.js decides which mode to show.
try { if ((localStorage.getItem('qrac.v1.uimode') || 'user') === 'user') document.documentElement.classList.add('pre-user'); } catch (e) { /* storage blocked */ }
