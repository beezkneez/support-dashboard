// 🎙 Talk during a screen share (Jud, 2026-12-23): a voice call between the
// person sharing and the person watching, on phones and computers.
//
// The call goes device to device (WebRTC, audio only, nothing recorded). The
// few set-up messages (offer / answer / bye / decline) travel through the
// screen share's own once-a-second replies, so this file knows nothing about
// the server: the page using it passes send() and ice() in, and hands it the
// messages that arrived with receive().
//
// Used by public/screen-share.js (staff app: the sharer's red bar and the
// helper's viewer) and copied as-is into the Kronara support desk's viewer.
//
//   var v = ScreenVoice.create({
//     host: element,                 // where the Talk button goes
//     myName: "Jud", otherName: function () { return "Sam"; },
//     send: function (msgs, done) {}, // done(errText|null)
//     ice: function (done) {},        // done(iceServers|null, errText)
//     onChange: function (state) {},  // idle | calling | ringing | live
//   });
//   v.receive(msgs); v.close("ended");
(function () {
  "use strict";
  if (window.ScreenVoice) return;
  var esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var RING_MS = 45000;      // an unanswered call gives up
  var GATHER_MS = 3000;     // wait this long for the relay addresses
  var LOST_MS = 12000;      // a dropped connection that doesn't come back ends the call
  var supported = function () { return !!(window.RTCPeerConnection && navigator.mediaDevices && navigator.mediaDevices.getUserMedia); };

  function css() {
    if (document.getElementById("svCss")) return;
    var st = document.createElement("style"); st.id = "svCss";
    st.textContent = ".sv-btn{border:0;border-radius:999px;padding:4px 12px;font-size:12px;font-weight:800;cursor:pointer;white-space:nowrap;font-family:inherit;line-height:1.4;}"
      + ".sv-talk{background:var(--green, var(--accent, #2e9d5b));color:#fff;}"
      + ".sv-ghost{background:rgba(255,255,255,.92);color:var(--red, #c0392b);}"
      + ".sv-plain{background:var(--card, #fff);color:var(--text-primary, #222);border:1px solid var(--line, rgba(0,0,0,.15));}"
      + ".sv-wrap{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;}"
      + ".sv-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green, #2e9d5b);margin-right:4px;animation:svBeat 1.2s ease-in-out infinite;}"
      + ".sv-muted .sv-dot{background:var(--red, #c0392b);animation:none;}"
      + "@keyframes svBeat{0%,100%{opacity:1}50%{opacity:.35}}"
      + "#svModal{position:fixed;inset:0;z-index:10060;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;padding:16px;}"
      + "#svModal .sv-card{background:var(--card, #fff);color:var(--text-primary, #222);max-width:380px;width:100%;border-radius:16px;padding:20px;box-shadow:0 10px 40px rgba(0,0,0,.35);text-align:center;}"
      + "#svModal .sv-card h3{margin:0 0 6px;font-size:18px;}"
      + "#svModal .sv-card p{margin:0 0 16px;font-size:14px;line-height:1.5;opacity:.8;}"
      + "#svModal .sv-row{display:flex;gap:8px;justify-content:center;flex-wrap:wrap;}"
      + "#svModal .sv-btn{padding:9px 18px;font-size:14px;}";
    document.head.appendChild(st);
  }
  function popup(title, text, yes, onYes, no, onNo) {
    css();
    var old = document.getElementById("svModal"); if (old) old.remove();
    var o = document.createElement("div"); o.id = "svModal"; o.setAttribute("data-no-unsaved", "1");
    o.innerHTML = '<div class="sv-card"><h3>' + esc(title) + "</h3><p>" + esc(text) + '</p><div class="sv-row">'
      + (no ? '<button type="button" class="sv-btn sv-plain" id="svNo">' + esc(no) + "</button>" : "")
      + '<button type="button" class="sv-btn sv-talk" id="svYes">' + esc(yes) + "</button></div></div>";
    document.body.appendChild(o);
    document.getElementById("svYes").onclick = function () { o.remove(); onYes && onYes(); };
    var n = document.getElementById("svNo"); if (n) n.onclick = function () { o.remove(); onNo && onNo(); };
    return o;
  }
  function closePopup() { var o = document.getElementById("svModal"); if (o) o.remove(); }
  function micWhy(e) {
    var n = e && e.name;
    if (n === "NotAllowedError" || n === "SecurityError") return "The microphone is blocked for this app. Allow it in the browser's site settings (the 🔒 next to the address, or Settings → this app on a phone) and try again.";
    if (n === "NotFoundError" || n === "OverconstrainedError") return "No microphone was found on this device.";
    if (n === "NotReadableError") return "The microphone is busy in another app. Close it and try again.";
    return "Couldn't turn the microphone on.";
  }
  function gathered(pc) {
    return new Promise(function (res) {
      if (pc.iceGatheringState === "complete") return res();
      var t = setTimeout(res, GATHER_MS);
      pc.addEventListener("icegatheringstatechange", function () { if (pc.iceGatheringState === "complete") { clearTimeout(t); res(); } });
    });
  }

  function create(o) {
    css();
    var C = null;          // the call: { cid, pc, stream, audio, mine, ringT, lostT, muted }
    var state = "idle", note = "";
    var seen = {};         // call ids already handled
    var other = function () { return (o.otherName && o.otherName()) || "They"; };
    var tell = function (m) { (o.notify || function (x) { popup("Talk", x, "OK"); })(m); };

    function set(s, n) { state = s; note = n || ""; draw(); try { o.onChange && o.onChange(s); } catch (e) {} }
    function draw() {
      var h = o.host; if (!h) return;
      if (!supported()) { h.innerHTML = ""; return; }
      var w = '<span class="sv-wrap' + (C && C.muted ? " sv-muted" : "") + '">';
      if (state === "idle") w += '<button type="button" class="sv-btn sv-talk" data-sv="talk" title="Talk by voice while you share">🎙 Talk</button>';
      else if (state === "calling") w += '<span style="font-size:12px;">📞 Calling ' + esc(other()) + '…</span><button type="button" class="sv-btn sv-ghost" data-sv="hang">Cancel</button>';
      else if (state === "ringing") w += '<button type="button" class="sv-btn sv-talk" data-sv="join">🎙 Join call</button>';
      else if (state === "live") w += '<span style="font-size:12px;white-space:nowrap;"><span class="sv-dot"></span>' + (note ? esc(note) : (C && C.muted ? "Muted" : "On call")) + "</span>"
        + '<button type="button" class="sv-btn sv-plain" data-sv="mute">' + (C && C.muted ? "🎙 Unmute" : "🔇 Mute") + "</button>"
        + '<button type="button" class="sv-btn sv-ghost" data-sv="hang">Hang up</button>';
      h.innerHTML = w + "</span>";
      Array.prototype.forEach.call(h.querySelectorAll("[data-sv]"), function (b) {
        b.onclick = function (e) {
          e.stopPropagation();
          var a = b.getAttribute("data-sv");
          if (a === "talk") call();
          else if (a === "hang") hang("bye");
          else if (a === "join" && C && C.offer) answer(C.offer);
          else if (a === "mute") mute();
        };
      });
    }

    // Made inside the tap, so phones let it play once the other side is heard.
    function audioEl() {
      var a = document.createElement("audio");
      a.autoplay = true; a.setAttribute("playsinline", ""); a.style.display = "none";
      document.body.appendChild(a);
      try { var p = a.play(); if (p && p.catch) p.catch(function () {}); } catch (e) {}
      return a;
    }
    function mic() { return navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: false }); }
    function icePromise() {
      return new Promise(function (res) { o.ice(function (list) { res(list && list.length ? list : [{ urls: "stun:stun.cloudflare.com:3478" }]); }); });
    }
    function newPc(list) {
      var pc = new RTCPeerConnection({ iceServers: list });
      pc.ontrack = function (e) {
        if (!C || C.pc !== pc) return;
        C.audio.srcObject = e.streams[0] || new MediaStream([e.track]);
        try { var p = C.audio.play(); if (p && p.catch) p.catch(function () {}); } catch (x) {}
      };
      pc.onconnectionstatechange = function () {
        if (!C || C.pc !== pc) return;
        var s = pc.connectionState;
        if (s === "connected") {
          clearTimeout(C.ringT); clearTimeout(C.lostT); C.lostT = null;
          if (state !== "live" || note) set("live", "");
        } else if (s === "disconnected") {
          set("live", "Reconnecting…");
          if (!C.lostT) C.lostT = setTimeout(function () { if (C && C.pc === pc) { hang("bye", "lost"); tell("The call dropped. Tap Talk to call again."); } }, LOST_MS);
        } else if (s === "failed") {
          var was = state; hang("bye", "failed");
          tell(was === "live" ? "The call dropped. Tap Talk to call again." : "Couldn't connect the call. The network may be blocking it; the screen share still works.");
        }
      };
      return pc;
    }
    function send(m) { m.name = o.myName || ""; o.send([m], function (err) { if (err && C && C.cid === m.cid && m.t !== "bye") { hang(null); tell(err); } }); }

    // Start a call.
    function call() {
      if (C || !supported()) return;
      var cid = Math.random().toString(36).slice(2) + Date.now().toString(36);
      seen[cid] = 1;
      C = { cid: cid, mine: true, audio: audioEl(), muted: false };
      set("calling");
      Promise.all([mic(), icePromise()]).then(function (r) {
        if (!C || C.cid !== cid) { r[0].getTracks().forEach(function (t) { t.stop(); }); return; }
        C.stream = r[0];
        C.pc = newPc(r[1]);
        C.stream.getTracks().forEach(function (t) { C.pc.addTrack(t, C.stream); });
        return C.pc.createOffer().then(function (d) { return C.pc.setLocalDescription(d); }).then(function () { return gathered(C.pc); }).then(function () {
          if (!C || C.cid !== cid) return;
          send({ t: "offer", cid: cid, sdp: C.pc.localDescription.sdp });
          C.ringT = setTimeout(function () { if (C && C.cid === cid && state === "calling") { hang("bye", "noanswer"); tell(other() + " didn't pick up."); } }, RING_MS);
        });
      }).catch(function (e) {
        var mine = C && C.cid === cid; hang(null);
        if (mine) tell(e && e.name ? micWhy(e) : "Couldn't start the call.");
      });
    }

    // Answer a call (Join).
    function answer(m) {
      if (!C || C.cid !== m.cid) return;
      closePopup();
      var cid = m.cid;
      C.audio = C.audio || audioEl();
      set("live", "Connecting…");
      Promise.all([mic(), icePromise()]).then(function (r) {
        if (!C || C.cid !== cid) { r[0].getTracks().forEach(function (t) { t.stop(); }); return; }
        C.stream = r[0];
        C.pc = newPc(r[1]);
        C.stream.getTracks().forEach(function (t) { C.pc.addTrack(t, C.stream); });
        return C.pc.setRemoteDescription({ type: "offer", sdp: m.sdp })
          .then(function () { return C.pc.createAnswer(); })
          .then(function (d) { return C.pc.setLocalDescription(d); })
          .then(function () { return gathered(C.pc); })
          .then(function () { if (C && C.cid === cid) send({ t: "answer", cid: cid, sdp: C.pc.localDescription.sdp }); });
      }).catch(function (e) {
        var mine = C && C.cid === cid;
        send({ t: "decline", cid: cid, why: e && e.name === "NotAllowedError" ? "nomic" : "error" });
        hang(null);
        if (mine) tell(e && e.name ? micWhy(e) : "Couldn't join the call.");
      });
    }

    function mute() {
      if (!C || !C.stream) return;
      C.muted = !C.muted;
      C.stream.getAudioTracks().forEach(function (t) { t.enabled = !C.muted; });
      draw();
    }

    // End the call here; tell the other side unless kind is null.
    function hang(kind, why) {
      if (!C) { set("idle"); return; }
      var c = C; C = null;
      clearTimeout(c.ringT); clearTimeout(c.lostT);
      if (kind) send({ t: kind, cid: c.cid, why: why || "" });
      try { c.stream && c.stream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {}
      try { c.pc && c.pc.close(); } catch (e) {}
      try { c.audio && (c.audio.srcObject = null, c.audio.remove()); } catch (e) {}
      closePopup();
      set("idle");
    }

    function receive(msgs) {
      (msgs || []).forEach(function (m) {
        if (!m || !m.cid) return;
        if (m.t === "offer") {
          if (seen[m.cid]) return;
          seen[m.cid] = 1;
          if ((m.age || 0) * 1000 > RING_MS) return;            // a call from before this page opened
          if (C && C.mine && state === "calling") {
            // Both tapped Talk at once: the person sharing's call wins, and
            // the viewer joins it (they wanted to talk anyway).
            if (o.side === "sharer") return;
            var a = C.audio; C.audio = null; hang(null);
            C = { cid: m.cid, mine: false, offer: m, audio: a, muted: false };
            answer(m); return;
          }
          if (C) { o.send([{ t: "decline", cid: m.cid, why: "busy", name: o.myName || "" }], function () {}); return; }
          C = { cid: m.cid, mine: false, offer: m, muted: false };
          set("ringing");
          C.ringT = setTimeout(function () { if (C && C.cid === m.cid && state === "ringing") hang(null); }, RING_MS - (m.age || 0) * 1000);
          var who = m.name || other();
          popup("📞 " + who + " wants to talk", "A voice call while you look at the screen together. Your microphone turns on when you join; you can mute or hang up any time.",
            "🎙 Join", function () { answer(m); },
            "Not now", function () { if (C && C.cid === m.cid) hang("decline", "no"); });
        } else if (m.t === "answer") {
          if (!C || C.cid !== m.cid || !C.mine || !C.pc || C.answered) return;
          C.answered = true;
          clearTimeout(C.ringT);
          set("live", "Connecting…");
          C.ringT = setTimeout(function () { if (C && C.cid === m.cid && C.pc.connectionState !== "connected") { hang("bye", "failed"); tell("Couldn't connect the call. The network may be blocking it; the screen share still works."); } }, 20000);
          C.pc.setRemoteDescription({ type: "answer", sdp: m.sdp }).catch(function () { hang("bye", "failed"); tell("Couldn't connect the call."); });
        } else if (m.t === "decline") {
          if (!C || C.cid !== m.cid) return;
          hang(null);
          tell(m.why === "nomic" ? other() + " couldn't turn their microphone on." : m.why === "busy" ? other() + " is already on a call." : other() + " can't talk right now.");
        } else if (m.t === "bye") {
          if (!C || C.cid !== m.cid) return;
          var wasLive = state === "live";
          hang(null);
          if (wasLive) tell(other() + " hung up.");
        }
      });
    }

    draw();
    return {
      receive: receive,
      close: function () { if (C) hang("bye", "ended"); else closePopup(); if (o.host) o.host.innerHTML = ""; o.host = null; },
      state: function () { return state; },
      setHost: function (h) { o.host = h; draw(); },
      call: function () { if (state === "idle") call(); },   // start a call without the Talk tap (support desk: screen + voice)
      supported: supported,
    };
  }

  window.ScreenVoice = { create: create, supported: supported };
})();
