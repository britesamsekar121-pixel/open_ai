import { useEffect, useRef, useState } from 'react';
import { CameraOff, Hand } from 'lucide-react';

export type GestureAction =
  | 'open_palm'
  | 'thumb_up'
  | 'thumb_down'
  | 'victory'
  | 'fist'
  | 'swipe_up'
  | 'swipe_down'
  | 'swipe_left'
  | 'swipe_right';

const LABELS: Record<GestureAction, string> = {
  open_palm: 'Open Palm · Stop',
  thumb_up: 'Thumbs Up · Yes',
  thumb_down: 'Thumbs Down · Cancel',
  victory: 'Peace · Toggle Mic',
  fist: 'Fist · Pause Media',
  swipe_up: 'Swipe Up · Scroll Up',
  swipe_down: 'Swipe Down · Scroll Down',
  swipe_left: 'Swipe Left · Next',
  swipe_right: 'Swipe Right · Previous',
};

const CONNECTIONS: [number, number][] = [
  [0, 1], [1, 2], [2, 3], [3, 4],
  [0, 5], [5, 6], [6, 7], [7, 8],
  [5, 9], [9, 10], [10, 11], [11, 12],
  [9, 13], [13, 14], [14, 15], [15, 16],
  [13, 17], [17, 18], [18, 19], [19, 20],
  [0, 17],
];

const MP_MAP: Record<string, GestureAction> = {
  Open_Palm: 'open_palm',
  Thumb_Up: 'thumb_up',
  Thumb_Down: 'thumb_down',
  Victory: 'victory',
  Closed_Fist: 'fist',
};

interface Props {
  onGesture: (action: GestureAction) => void;
  onClose: () => void;
}

export function CameraGestures({ onGesture, onClose }: Props) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const onGestureRef = useRef(onGesture);
  onGestureRef.current = onGesture;

  const [status, setStatus] = useState<string>('Starting camera…');
  const [badge, setBadge] = useState<string>('');
  const [err, setErr] = useState<string>('');

  useEffect(() => {
    let alive = true;
    let raf = 0;
    let stream: MediaStream | null = null;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let recognizer: any = null;
    let lastTs = -1;
    let lastFired = 0;
    let holdName: GestureAction | null = null;
    let holdCount = 0;
    const wristHist: { x: number; y: number; t: number }[] = [];

    const fire = (action: GestureAction) => {
      const now = performance.now();
      if (now - lastFired < 1400) return;
      lastFired = now;
      holdName = null;
      holdCount = 0;
      wristHist.length = 0;
      setBadge(LABELS[action]);
      onGestureRef.current(action);
      window.setTimeout(() => {
        if (alive) setBadge((b) => (b === LABELS[action] ? '' : b));
      }, 1500);
    };

    const start = async () => {
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { width: 320, height: 240, facingMode: 'user' },
          audio: false,
        });
        if (!alive) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        await video.play();
        setStatus('Loading hand tracker…');

        const { FilesetResolver, GestureRecognizer } = await import('@mediapipe/tasks-vision');
        const vision = await FilesetResolver.forVisionTasks(
          'https://cdn.jsdelivr.net/npm/@mediapipe/tasks-vision@latest/wasm',
        );
        recognizer = await GestureRecognizer.createFromOptions(vision, {
          baseOptions: {
            modelAssetPath:
              'https://storage.googleapis.com/mediapipe-models/gesture_recognizer/gesture_recognizer/float16/1/gesture_recognizer.task',
          },
          runningMode: 'VIDEO',
          numHands: 1,
        });
        if (!alive) return;
        setStatus('Ready · Show a gesture');

        const loop = () => {
          if (!alive) return;
          const v = videoRef.current;
          const c = canvasRef.current;
          if (v && c && v.readyState >= 2) {
            if (c.width !== v.videoWidth || c.height !== v.videoHeight) {
              c.width = v.videoWidth;
              c.height = v.videoHeight;
            }
            const ctx = c.getContext('2d');
            if (ctx) {
              ctx.clearRect(0, 0, c.width, c.height);
              const ts = performance.now();
              if (ts !== lastTs) {
                lastTs = ts;
                const res = recognizer.recognizeForVideo(v, ts);
                const hand = res?.landmarks?.[0];
                if (hand) {
                  // Draw mirrored red HUD skeleton
                  ctx.strokeStyle = 'rgba(255, 70, 60, 0.85)';
                  ctx.lineWidth = 2;
                  for (const [a, b] of CONNECTIONS) {
                    const pa = hand[a];
                    const pb = hand[b];
                    if (!pa || !pb) continue;
                    ctx.beginPath();
                    ctx.moveTo((1 - pa.x) * c.width, pa.y * c.height);
                    ctx.lineTo((1 - pb.x) * c.width, pb.y * c.height);
                    ctx.stroke();
                  }
                  ctx.fillStyle = '#ff9e80';
                  for (const pt of hand) {
                    ctx.beginPath();
                    ctx.arc((1 - pt.x) * c.width, pt.y * c.height, 2.5, 0, Math.PI * 2);
                    ctx.fill();
                  }

                  // Swipe detection from mirrored wrist delta over ~350 ms
                  const w = hand[0];
                  const mx = 1 - w.x;
                  const my = w.y;
                  wristHist.push({ x: mx, y: my, t: ts });
                  while (wristHist.length && ts - wristHist[0].t > 380) wristHist.shift();
                  let swiped = false;
                  if (wristHist.length >= 4 && ts - lastFired >= 1400) {
                    const dx = mx - wristHist[0].x;
                    const dy = my - wristHist[0].y;
                    if (Math.abs(dx) > 0.24 && Math.abs(dx) > Math.abs(dy) * 1.4) {
                      fire(dx > 0 ? 'swipe_right' : 'swipe_left');
                      swiped = true;
                    } else if (Math.abs(dy) > 0.24 && Math.abs(dy) > Math.abs(dx) * 1.4) {
                      fire(dy > 0 ? 'swipe_down' : 'swipe_up');
                      swiped = true;
                    }
                  }

                  // Static gesture detection with stability hold (3 frames)
                  if (!swiped) {
                    const top = res?.gestures?.[0]?.[0];
                    const mapped = top && top.score >= 0.58 ? MP_MAP[top.categoryName] : undefined;
                    if (mapped) {
                      if (mapped === holdName) holdCount += 1;
                      else {
                        holdName = mapped;
                        holdCount = 1;
                      }
                      if (holdCount >= 4) fire(mapped);
                    } else {
                      holdName = null;
                      holdCount = 0;
                    }
                  }
                } else {
                  wristHist.length = 0;
                  holdName = null;
                  holdCount = 0;
                }
              }
            }
          }
          raf = window.requestAnimationFrame(loop);
        };
        raf = window.requestAnimationFrame(loop);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        setErr(msg.includes('Permission') || msg.includes('denied') ? 'Camera permission denied.' : `Camera error: ${msg}`);
        setStatus('');
      }
    };

    void start();

    return () => {
      alive = false;
      window.cancelAnimationFrame(raf);
      if (stream) stream.getTracks().forEach((t) => t.stop());
      try {
        recognizer?.close?.();
      } catch {
        /* ignore */
      }
    };
  }, []);

  return (
    <div
      style={{
        position: 'fixed',
        right: 22,
        bottom: 92,
        width: 240,
        borderRadius: 14,
        overflow: 'hidden',
        background: 'rgba(14, 4, 6, 0.92)',
        border: '1px solid rgba(255, 70, 60, 0.45)',
        boxShadow: '0 8px 28px rgba(0, 0, 0, 0.55)',
        zIndex: 40,
        backdropFilter: 'blur(8px)',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '6px 10px',
          fontSize: 11,
          letterSpacing: '0.08em',
          textTransform: 'uppercase',
          color: '#ffb4ab',
          borderBottom: '1px solid rgba(255, 70, 60, 0.25)',
        }}
      >
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Hand size={13} /> Gestures · Local
        </span>
        <button
          type="button"
          onClick={onClose}
          aria-label="Turn off camera gestures"
          style={{
            background: 'none',
            border: 0,
            color: '#ff8a80',
            cursor: 'pointer',
            display: 'flex',
            padding: 2,
          }}
        >
          <CameraOff size={13} />
        </button>
      </div>
      <div style={{ position: 'relative', width: 240, height: 180, background: '#090304' }}>
        <video
          ref={videoRef}
          muted
          playsInline
          style={{
            width: '100%',
            height: '100%',
            objectFit: 'cover',
            transform: 'scaleX(-1)',
            opacity: 0.72,
          }}
        />
        <canvas
          ref={canvasRef}
          style={{
            position: 'absolute',
            inset: 0,
            width: '100%',
            height: '100%',
            pointerEvents: 'none',
          }}
        />
        {(badge || status || err) && (
          <div
            style={{
              position: 'absolute',
              left: 8,
              right: 8,
              bottom: 8,
              padding: '4px 8px',
              borderRadius: 8,
              fontSize: 11,
              textAlign: 'center',
              color: err ? '#ffb4ab' : badge ? '#fff' : '#f2c8c4',
              background: badge ? 'rgba(220, 40, 30, 0.85)' : 'rgba(0, 0, 0, 0.65)',
            }}
          >
            {err || badge || status}
          </div>
        )}
      </div>
    </div>
  );
}
