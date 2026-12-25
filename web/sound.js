(function () {
  'use strict';

  var MODES = [
    ['off', 'Звук: выключен'],
    ['clicks', 'Щелчки — как у дозиметра'],
    ['tone', 'Тон — выше скорость, выше звук'],
    ['park', 'Парктроник — чаще, когда быстрее'],
    ['coins', 'Монетки — как в игре'],
    ['rain', 'Дождь — от капель до ливня'],
    ['modem', 'Модем 56k — от писка к шуму'],
    ['synth', 'Синтвейв — музыка разгоняется'],
    ['engine', 'Двигатель — громче и выше']
  ];

  var ctx = null, master = null, noiseBuf = null, timer = 0, active = null, mode = 'off';
  var frac = 0, phase = 'idle';

  function ensureCtx() {
    if (ctx) return true;
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return false;
    ctx = new AC();
    master = ctx.createGain();
    master.gain.value = 0;
    master.connect(ctx.destination);
    var len = Math.floor(ctx.sampleRate * 1.2);
    noiseBuf = ctx.createBuffer(1, len, ctx.sampleRate);
    var d = noiseBuf.getChannelData(0);
    for (var i = 0; i < len; i++) d[i] = Math.random() * 2 - 1;
    return true;
  }

  function noiseSource(loop) {
    var s = ctx.createBufferSource();
    s.buffer = noiseBuf;
    s.loop = !!loop;
    return s;
  }

  function noiseLoop(filters, gainValue) {
    var src = noiseSource(true);
    var node = src;
    (filters || []).forEach(function (f) {
      var bq = ctx.createBiquadFilter();
      bq.type = f[0];
      bq.frequency.value = f[1];
      if (f[2] != null) bq.Q.value = f[2];
      node.connect(bq);
      node = bq;
    });
    var g = ctx.createGain();
    g.gain.value = gainValue || 0;
    node.connect(g);
    g.connect(master);
    src.start();
    return { src: src, gain: g, filter: node };
  }

  function blip(t, freq, dur, type, peak) {
    var o = ctx.createOscillator();
    var g = ctx.createGain();
    o.type = type || 'sine';
    o.frequency.setValueAtTime(freq, t);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(peak, t + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    o.connect(g);
    g.connect(master);
    o.start(t);
    o.stop(t + dur + 0.02);
  }

  function click(t, freq, peak) {
    var src = noiseSource(false);
    var bp = ctx.createBiquadFilter();
    bp.type = 'bandpass';
    bp.frequency.value = freq;
    bp.Q.value = 2.5;
    var g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(peak, t + 0.002);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.035);
    src.connect(bp);
    bp.connect(g);
    g.connect(master);
    src.start(t);
    src.stop(t + 0.06);
  }

  function persistent(freq, type, gain, filterType, filterFreq, q) {
    var o = ctx.createOscillator();
    o.type = type;
    o.frequency.value = freq;
    var node = o;
    var filter = null;
    if (filterType) {
      filter = ctx.createBiquadFilter();
      filter.type = filterType;
      filter.frequency.value = filterFreq || 1000;
      if (q != null) filter.Q.value = q;
      node.connect(filter);
      node = filter;
    }
    var g = ctx.createGain();
    g.gain.value = gain || 0;
    node.connect(g);
    g.connect(master);
    o.start();
    return { osc: o, gain: g, filter: filter };
  }

  function stopAll() {
    if (timer) { clearInterval(timer); timer = 0; }
    if (active && active.cleanup) {
      try { active.cleanup(); } catch (e) {}
    }
    active = null;
  }

  function build(kind) {
    var parts = [];
    var persistentNodes = [];

    function add(node) { if (node) parts.push(node); return node; }

    if (kind === 'tone') {
      var a = persistent(220, 'sine', 0.0);
      var b = persistent(220, 'triangle', 0.0);
      persistentNodes.push(a, b);
      return {
        cleanup: function () { persistentNodes.forEach(function (n) { try { n.osc.stop(); } catch (e) {} try { n.osc.disconnect(); n.gain.disconnect(); } catch (e) {} }); },
        tick: function (now, f) {
          var hz = 180 * Math.pow(2, f * 2.6);
          a.osc.frequency.setTargetAtTime(hz, now, 0.05);
          b.osc.frequency.setTargetAtTime(hz * 1.5, now, 0.05);
          a.gain.gain.setTargetAtTime(0.07 + 0.05 * f, now, 0.08);
          b.gain.gain.setTargetAtTime(0.025 + 0.02 * f, now, 0.08);
        }
      };
    }

    if (kind === 'park') {
      var p = persistent(880, 'sine', 0);
      persistentNodes.push(p);
      var nextP = 0;
      return {
        cleanup: function () { try { p.osc.stop(); p.osc.disconnect(); p.gain.disconnect(); } catch (e) {} },
        tick: function (now, f) {
          if (f > 0.84) {
            p.gain.gain.setTargetAtTime(0.07, now, 0.04);
            nextP = now;
            return;
          }
          p.gain.gain.setTargetAtTime(0, now, 0.03);
          if (nextP < now) nextP = now;
          var iv = Math.max(0.07, 1.05 - 0.95 * f);
          while (nextP < now + 0.12) {
            var t = Math.max(nextP, now);
            p.gain.gain.setValueAtTime(0.0001, t);
            p.gain.gain.linearRampToValueAtTime(0.09, t + 0.008);
            p.gain.gain.setValueAtTime(0.09, t + 0.07);
            p.gain.gain.linearRampToValueAtTime(0.0001, t + 0.1);
            nextP += iv;
          }
        }
      };
    }

    if (kind === 'coins') {
      var nextCoin = 0;
      return {
        cleanup: function () {},
        tick: function (now, f) {
          if (nextCoin < now) nextCoin = now;
          var iv = Math.max(0.05, 0.42 - 0.37 * f);
          while (nextCoin < now + 0.1) {
            var t = nextCoin;
            var base = 1568 + Math.floor(Math.random() * 5) * 180;
            blip(t, base, 0.07, 'square', 0.028);
            blip(t + 0.045, base * 1.5, 0.12, 'square', 0.03);
            nextCoin += iv * (0.6 + Math.random() * 0.8);
          }
        }
      };
    }

    if (kind === 'rain') {
      var rain = add(noiseLoop([['highpass', 600], ['lowpass', 5200]], 0));
      var nextR = 0;
      return {
        cleanup: function () { try { rain.src.stop(); rain.src.disconnect(); } catch (e) {} },
        tick: function (now, f) {
          var t = Math.max(now, nextR);
          rain.gain.gain.setTargetAtTime(0.015 + 0.28 * f, now, 0.12);
          if (nextR < now) nextR = now;
          var iv = Math.max(0.03, 0.5 - 0.45 * f);
          while (nextR < now + 0.1) {
            blip(nextR, 900 + Math.random() * 1700, 0.04, 'sine', 0.03 + 0.05 * f);
            nextR += iv * (0.6 + Math.random() * 0.8);
          }
        }
      };
    }

    if (kind === 'modem') {
      var m = persistent(1200, 'square', 0.01);
      persistentNodes.push(m);
      var hiss = add(noiseLoop([['bandpass', 2400, 0.8]], 0));
      var nextM = 0;
      var tones = [1070, 1270, 2025, 2225, 980];
      return {
        cleanup: function () {
          try { m.osc.stop(); m.osc.disconnect(); m.gain.disconnect(); } catch (e) {}
          try { hiss.src.stop(); hiss.src.disconnect(); } catch (e) {}
        },
        tick: function (now, f) {
          if (nextM < now) nextM = now;
          var iv = Math.max(0.05, 0.24 - 0.2 * f);
          while (nextM < now + 0.12) {
            m.osc.frequency.setValueAtTime(tones[Math.floor(Math.random() * tones.length)], nextM);
            nextM += iv * (0.7 + Math.random() * 0.6);
          }
          m.gain.gain.setTargetAtTime(0.018 + 0.02 * f, now, 0.1);
          hiss.gain.gain.setTargetAtTime(Math.max(0, f - 0.45) * 0.22, now, 0.15);
        }
      };
    }

    if (kind === 'synth') {
      var bassSeq = [55, 55, 65.41, 73.42, 55, 55, 82.41, 73.42];
      var arpSeq = [220, 261.63, 293.66, 329.63, 392, 440, 523.25, 587.33, 659.25, 783.99];
      var bass = persistent(55, 'sawtooth', 0.035, 'lowpass', 420, 1);
      persistentNodes.push(bass);
      var nextNote = 0, n = 0, beat = 0;
      return {
        cleanup: function () { try { bass.osc.stop(); bass.osc.disconnect(); bass.filter.disconnect(); bass.gain.disconnect(); } catch (e) {} },
        tick: function (now, f) {
          if (nextNote < now) nextNote = now;
          var iv = Math.max(0.06, 0.46 - 0.4 * f);
          while (nextNote < now + 0.1) {
            var t = nextNote;
            if (beat++ % 4 === 0) bass.osc.frequency.setValueAtTime(bassSeq[(n >> 2) % bassSeq.length], t);
            var freq = arpSeq[(n++) % arpSeq.length] * (f > 0.7 ? 2 : 1);
            blip(t, freq, 0.16, 'triangle', 0.07);
            blip(t, freq * 2, 0.06, 'sine', 0.025);
            nextNote += iv;
          }
          bass.gain.gain.setTargetAtTime(0.03 + 0.03 * f, now, 0.15);
        }
      };
    }

    if (kind === 'engine') {
      var eng = persistent(45, 'sawtooth', 0, 'lowpass', 400, 1.4);
      persistentNodes.push(eng);
      var rumble = add(noiseLoop([['lowpass', 500]], 0));
      return {
        cleanup: function () {
          try { eng.osc.stop(); eng.osc.disconnect(); eng.filter.disconnect(); eng.gain.disconnect(); } catch (e) {}
          try { rumble.src.stop(); rumble.src.disconnect(); } catch (e) {}
        },
        tick: function (now, f) {
          var hz = 42 + f * 170;
          eng.osc.frequency.setTargetAtTime(hz, now, 0.08);
          if (eng.filter) eng.filter.frequency.setTargetAtTime(260 + f * 1100, now, 0.1);
          eng.gain.gain.setTargetAtTime(0.07 + 0.09 * f, now, 0.1);
          rumble.gain.gain.setTargetAtTime(0.02 + 0.06 * f, now, 0.15);
        }
      };
    }

    // default: clicks (geiger)
    var nextC = 0;
    return {
      cleanup: function () {},
      tick: function (now, f) {
        if (nextC < now) nextC = now;
        var iv = Math.max(0.035, 0.5 - 0.46 * f);
        while (nextC < now + 0.1) {
          click(nextC, 1800 + Math.random() * 2600, 0.22);
          nextC += iv * (0.55 + Math.random() * 0.9);
        }
      }
    };
  }

  function tick() {
    if (!ctx || !active) return;
    try { active.tick(ctx.currentTime, frac, phase); } catch (e) {}
  }

  function start(newMode) {
    stop();
    mode = newMode || 'off';
    if (!MODES.some(function (m) { return m[0] === mode; }) || mode === 'off') { mode = 'off'; return; }
    if (!ensureCtx()) { mode = 'off'; return; }
    try {
      if (ctx.state === 'suspended') ctx.resume();
      master.gain.cancelScheduledValues(ctx.currentTime);
      master.gain.setValueAtTime(0.0001, ctx.currentTime);
      master.gain.linearRampToValueAtTime(0.9, ctx.currentTime + 0.15);
      active = build(mode);
      timer = setInterval(tick, 42);
      tick();
    } catch (e) {
      stopAll();
    }
  }

  function stop() {
    stopAll();
    if (ctx && master) {
      try {
        master.gain.cancelScheduledValues(ctx.currentTime);
        master.gain.setTargetAtTime(0, ctx.currentTime, 0.05);
      } catch (e) {}
    }
  }

  function frame(f, ph) {
    frac = Math.max(0, Math.min(1, Number(f) || 0));
    if (ph) phase = ph;
  }

  function current() { return mode; }

  window.NetToolsSound = { MODES: MODES, start: start, stop: stop, frame: frame, current: current };
})();
