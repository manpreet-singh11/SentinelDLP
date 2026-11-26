"""SentinelDLP - Aurora SOC redesign (PySide6).

Drop this file into SentinelDLP/gui/ and in main.py use:
    from gui.neo import NeoMainWindow as MainWindow
Your existing Events / Incidents / Evidence / Simulation / Settings views are
re-used unchanged (re-skinned by the global stylesheet below).
Preview without the backend:  python -m gui.neo
"""
from __future__ import annotations

import inspect
import math
import random
import sys
import time

from PySide6.QtCore import (QEasingCurve, QPoint, QPointF, QPropertyAnimation, QRectF, Property,
                            QParallelAnimationGroup, Qt, QTimer, QVariantAnimation, Signal)
from PySide6.QtGui import (QBrush, QColor, QFont, QFontMetrics, QLinearGradient, QPainter,
                           QPainterPath, QPen, QRadialGradient)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QFrame, QGraphicsOpacityEffect,
                               QGridLayout, QHBoxLayout, QHeaderView, QLabel, QMainWindow, QPushButton,
                               QScrollArea, QStackedWidget, QStyledItemDelegate, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

# --------------------------------------------------------------------------- tokens
BG0 = "#060914"
VIOLET, CYAN, MAGENTA, BLUE, GREEN = "#7c3aed", "#22d3ee", "#ec4899", "#4f8cff", "#34d399"
SEV = {  # (vivid, soft)
    "CRITICAL": ("#ff4d6d", "#ffb3c1"), "HIGH": ("#ff8a3d", "#ffd0a8"),
    "MEDIUM": ("#facc15", "#fdeea3"), "LOW": ("#38bdf8", "#bae6fd"),
}
STATUS = {"NEW": "#38bdf8", "INVESTIGATING": "#a78bfa", "CONFIRMED": "#ff4d6d",
          "FALSE_POSITIVE": GREEN, "RESOLVED": GREEN}


def sev_of(score) -> str:
    s = float(score or 0)
    return "CRITICAL" if s >= 75 else "HIGH" if s >= 50 else "MEDIUM" if s >= 25 else "LOW"


def qc(hex_, a=255) -> QColor:
    c = QColor(hex_)
    c.setAlpha(a)
    return c


QSS = f"""
QWidget {{ color:#e6ebff; background:transparent; }}
QMainWindow, QDialog, QMessageBox {{ background:#0a0f1f; }}
QLabel#h1 {{ font-size:26px; font-weight:700; color:#fff; }}
QLabel#h2 {{ font-size:15px; font-weight:600; color:#fff; }}
QLabel#sub {{ color:#8b97b8; }}
QLabel#kpiTitle {{ color:#9aa6c8; font-size:12px; }}
QLabel#kpiValue {{ font-size:34px; font-weight:700; color:#fff; }}
QPushButton {{ background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12);
  border-radius:10px; padding:8px 16px; font-weight:600; }}
QPushButton:hover {{ background:rgba(124,58,237,0.28); border-color:rgba(167,139,250,0.75); }}
QPushButton:pressed {{ background:rgba(124,58,237,0.5); }}
QPushButton:disabled {{ color:#5d6788; }}
QPushButton#primary {{ border:none; color:#fff; background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {VIOLET},stop:1 #0891b2); }}
QPushButton#primary:hover {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #8b5cf6,stop:1 {CYAN}); }}
QPushButton#nav {{ text-align:left; padding:0 16px; border:none; background:transparent; color:#8b97b8;
  border-radius:12px; font-size:14px; }}
QPushButton#nav:hover {{ color:#fff; background:rgba(255,255,255,0.04); }}
QPushButton#nav:checked {{ color:#fff; background:transparent; }}
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit {{ background:rgba(8,12,28,0.65);
  border:1px solid rgba(255,255,255,0.10); border-radius:10px; padding:8px 12px; selection-background-color:{VIOLET}; }}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus {{ border-color:{CYAN}; }}
QComboBox::drop-down {{ border:none; width:26px; }}
QComboBox QAbstractItemView {{ background:#0e1428; border:1px solid rgba(255,255,255,0.12);
  selection-background-color:rgba(124,58,237,0.55); outline:0; }}
QTableView, QTableWidget, QTreeView, QListView {{ background:transparent; border:none; gridline-color:transparent;
  selection-background-color:rgba(124,58,237,0.22); selection-color:#fff; outline:0; }}
QTableView::item {{ border-bottom:1px solid rgba(255,255,255,0.05); padding:4px 10px; }}
QHeaderView::section {{ background:transparent; color:#8b97b8; border:none;
  border-bottom:1px solid rgba(255,255,255,0.10); padding:10px 12px; font-weight:600; }}
QScrollBar:vertical {{ background:transparent; width:10px; margin:2px; }}
QScrollBar:horizontal {{ background:transparent; height:10px; margin:2px; }}
QScrollBar::handle {{ background:rgba(255,255,255,0.16); border-radius:4px; min-height:36px; min-width:36px; }}
QScrollBar::handle:hover {{ background:rgba(34,211,238,0.6); }}
QScrollBar::add-line, QScrollBar::sub-line {{ width:0; height:0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background:none; }}
QSplitter::handle {{ background:rgba(255,255,255,0.06); }}
QTabWidget::pane {{ border:none; }}
QTabBar::tab {{ padding:10px 18px; color:#8b97b8; border-bottom:2px solid transparent; }}
QTabBar::tab:selected {{ color:#fff; border-bottom:2px solid {CYAN}; }}
QStatusBar {{ background:rgba(6,9,20,0.8); border-top:1px solid rgba(255,255,255,0.07); color:#8b97b8; }}
QToolTip, QMenu {{ background:#0e1428; color:#fff; border:1px solid {VIOLET}; padding:6px; }}
QMenu::item:selected {{ background:rgba(124,58,237,0.5); }}
"""


# --------------------------------------------------------------------------- background
class Aurora(QWidget):
    """Slowly drifting colour blobs behind the whole app."""
    BLOBS = [(VIOLET, .20, .15, .60, .9, 0.0), (CYAN, .88, .22, .46, .7, 2.0),
             (MAGENTA, .62, .98, .52, .8, 4.0), (BLUE, .08, .88, .48, .6, 1.0)]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.t = 0.0
        QTimer(self, interval=40, timeout=self._tick).start()

    def _tick(self):
        if self.isVisible():
            self.t += 0.04
            self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(BG0))
        w, h = self.width(), self.height()
        for col, bx, by, r, sp, ph in self.BLOBS:
            cx = w * (bx + .09 * math.sin(self.t * sp * .5 + ph))
            cy = h * (by + .09 * math.cos(self.t * sp * .4 + ph))
            g = QRadialGradient(cx, cy, max(w, h) * r)
            g.setColorAt(0, qc(col, 78))
            g.setColorAt(1, qc(col, 0))
            p.fillRect(self.rect(), g)


class Glass(QFrame):
    """Frosted card with a gradient border that glows on hover."""

    def __init__(self, accent=VIOLET, radius=18, parent=None):
        super().__init__(parent)
        self.accent, self.r, self._glow = QColor(accent), radius, 0.0
        self._anim = QPropertyAnimation(self, b"glow", self, duration=280, easingCurve=QEasingCurve.OutCubic)

    def _get(self):
        return self._glow

    def _set(self, v):
        self._glow = v
        self.update()

    glow = Property(float, _get, _set)

    def enterEvent(self, e):
        self._go(1.0)

    def leaveEvent(self, e):
        self._go(0.0)

    def _go(self, v):
        self._anim.stop()
        self._anim.setEndValue(v)
        self._anim.start()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r, a, g_ = QRectF(self.rect()).adjusted(1, 1, -1, -1), self.accent, self._glow
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(9, 13, 28, 150))
        p.drawRoundedRect(r, self.r, self.r)
        f = QLinearGradient(r.topLeft(), r.bottomRight())
        f.setColorAt(0, QColor(255, 255, 255, int(16 + 12 * g_)))
        f.setColorAt(1, QColor(255, 255, 255, 5))
        p.setBrush(f)
        p.drawRoundedRect(r, self.r, self.r)
        t = QRadialGradient(r.topRight(), r.width() * .85)
        t.setColorAt(0, qc(a.name(), int(34 + 46 * g_)))
        t.setColorAt(1, qc(a.name(), 0))
        p.setBrush(t)
        p.drawRoundedRect(r, self.r, self.r)
        b = QLinearGradient(r.topLeft(), r.bottomRight())
        b.setColorAt(0, qc(a.name(), int(120 + 120 * g_)))
        b.setColorAt(.55, QColor(255, 255, 255, 20))
        b.setColorAt(1, qc(a.name(), 70))
        p.setPen(QPen(QBrush(b), 1.2))
        p.setBrush(Qt.NoBrush)
        p.drawRoundedRect(r, self.r, self.r)


# --------------------------------------------------------------------------- charts & cards
class KpiCard(Glass):
    def __init__(self, title, accent):
        super().__init__(accent)
        self.setMinimumHeight(122)
        self.series, self._val = [], 0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 14)
        self.t, self.v = QLabel(title), QLabel("0")
        self.t.setObjectName("kpiTitle")
        self.v.setObjectName("kpiValue")
        lay.addWidget(self.t)
        lay.addWidget(self.v)
        lay.addStretch()
        self._cnt = QVariantAnimation(self, duration=1000, easingCurve=QEasingCurve.OutExpo,
                                      valueChanged=lambda x: self.v.setText(f"{int(x):,}"))

    def set_value(self, n, series=None):
        self._cnt.stop()
        self._cnt.setStartValue(self._val)
        self._cnt.setEndValue(int(n))
        self._cnt.start()
        self._val = int(n)
        if series is not None:
            self.series = series
            self.update()

    def paintEvent(self, e):
        super().paintEvent(e)
        s = self.series
        if len(s) < 2:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        box = QRectF(self.width() * .46, self.height() - 52, self.width() * .50, 34)
        mx = max(max(s), 1)
        pts = [QPointF(box.left() + box.width() * i / (len(s) - 1), box.bottom() - box.height() * v / mx)
               for i, v in enumerate(s)]
        line = QPainterPath(pts[0])
        for q in pts[1:]:
            line.lineTo(q)
        area = QPainterPath(line)
        area.lineTo(box.bottomRight())
        area.lineTo(box.bottomLeft())
        g = QLinearGradient(0, box.top(), 0, box.bottom())
        g.setColorAt(0, qc(self.accent.name(), 90))
        g.setColorAt(1, qc(self.accent.name(), 0))
        p.fillPath(area, g)
        p.setPen(QPen(self.accent, 2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(line)


class Donut(QWidget):
    ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    def __init__(self):
        super().__init__()
        self.data, self._p = {}, 1.0
        self.setMinimumSize(190, 190)
        self._a = QVariantAnimation(self, duration=1200, easingCurve=QEasingCurve.OutCubic,
                                    valueChanged=self._step)

    def _step(self, v):
        self._p = v
        self.update()

    def set_data(self, d):
        self.data = d
        self._a.stop()
        self._a.setStartValue(0.0)
        self._a.setEndValue(1.0)
        self._a.start()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        side = min(self.width(), self.height()) - 28
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        p.setPen(QPen(QColor(255, 255, 255, 18), 18))
        p.drawEllipse(rect)
        total = sum(self.data.get(k, 0) for k in self.ORDER)
        start = 90 * 16
        for k in self.ORDER:
            n = self.data.get(k, 0)
            if not n or not total:
                continue
            span = -int(360 * 16 * n / total * self._p)
            pen = QPen(QColor(SEV[k][0]), 18)
            pen.setCapStyle(Qt.RoundCap)
            p.setPen(pen)
            p.drawArc(rect, start, span + (5 * 16 if span < -10 * 16 else 0))
            start += span
        p.setPen(QColor("#fff"))
        f = QFont(self.font())
        f.setPixelSize(30)
        f.setBold(True)
        p.setFont(f)
        p.drawText(rect.adjusted(0, -10, 0, -10), Qt.AlignCenter, f"{int(total * self._p):,}")
        f.setPixelSize(12)
        f.setBold(False)
        p.setFont(f)
        p.setPen(QColor("#8b97b8"))
        p.drawText(rect.adjusted(0, 38, 0, 38), Qt.AlignCenter, "events")


class AreaChart(QWidget):
    def __init__(self):
        super().__init__()
        self.vals, self._p = [], 1.0
        self.setMinimumHeight(190)
        self._a = QVariantAnimation(self, duration=1300, easingCurve=QEasingCurve.OutCubic, valueChanged=self._step)

    def _step(self, v):
        self._p = v
        self.update()

    def set_values(self, vals):
        self.vals = list(vals)
        self._a.stop()
        self._a.setStartValue(0.0)
        self._a.setEndValue(1.0)
        self._a.start()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(self.rect()).adjusted(6, 10, -6, -24)
        p.setPen(QPen(QColor(255, 255, 255, 16), 1))
        for i in range(4):
            y = r.top() + r.height() * i / 3
            p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y))
        p.setPen(QColor("#6b7799"))
        p.drawText(QRectF(r.left(), r.bottom() + 6, 80, 16), Qt.AlignLeft, "earlier")
        p.drawText(QRectF(r.right() - 80, r.bottom() + 6, 80, 16), Qt.AlignRight, "latest")
        v = self.vals
        if len(v) < 2:
            return
        top = max(max(v), 1)
        pts = [QPointF(r.left() + r.width() * i / (len(v) - 1), r.bottom() - r.height() * x / top * .92)
               for i, x in enumerate(v)]
        path = QPainterPath(pts[0])
        for a, b in zip(pts, pts[1:]):
            mid = (a.x() + b.x()) / 2
            path.cubicTo(mid, a.y(), mid, b.y(), b.x(), b.y())
        p.setClipRect(QRectF(r.left() - 6, 0, r.width() * self._p + 12, self.height()))
        fill = QPainterPath(path)
        fill.lineTo(r.right(), r.bottom())
        fill.lineTo(r.left(), r.bottom())
        fill.closeSubpath()
        g = QLinearGradient(0, r.top(), 0, r.bottom())
        g.setColorAt(0, qc(VIOLET, 130))
        g.setColorAt(1, qc(CYAN, 0))
        p.fillPath(fill, g)
        sg = QLinearGradient(r.left(), 0, r.right(), 0)
        sg.setColorAt(0, QColor(VIOLET))
        sg.setColorAt(.55, QColor(CYAN))
        sg.setColorAt(1, QColor(MAGENTA))
        p.setPen(QPen(QBrush(sg), 2.8, Qt.SolidLine, Qt.RoundCap))
        p.drawPath(path)


# --------------------------------------------------------------------------- table badges
class BadgeDelegate(QStyledItemDelegate):
    def paint(self, p, opt, idx):
        text = str(idx.data() or "")
        key = text.upper()
        if key.isdigit():
            col, soft = SEV[sev_of(key)]
        elif key in SEV:
            col, soft = SEV[key]
        else:
            col = STATUS.get(key, "#94a3b8")
            soft = QColor(col).lighter(150).name()
        p.save()
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(opt.rect).adjusted(8, 9, -8, -9)
        g = QLinearGradient(r.topLeft(), r.bottomRight())
        g.setColorAt(0, qc(col, 70))
        g.setColorAt(1, qc(col, 24))
        p.setBrush(g)
        p.setPen(QPen(qc(col, 170), 1))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        f = QFont(opt.font)
        f.setPixelSize(11)
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor(soft))
        p.drawText(r, Qt.AlignCenter, text.replace("_", " "))
        p.restore()


# --------------------------------------------------------------------------- demo data
def _demo():
    rnd, now = random.Random(7), time.time()
    ev = []
    for _ in range(300):
        score = min(100, int(rnd.expovariate(1 / 24)))
        ev.append({"timestamp": now - rnd.random() * 21600, "risk_score": score, "severity": sev_of(score),
                   "destination_type": rnd.choices(["LOCAL", "USB", "NETWORK_SHARE", "CLOUD_FOLDER"], [5, 2, 2, 1])[0],
                   "content_patterns": ["CREDIT_CARD"] if rnd.random() < .12 else [],
                   "integrity_status": "MISMATCH" if rnd.random() < .03 else "MATCH"})
    titles = ["Critical data exfiltration to removable USB storage", "Credit card numbers copied to network share",
              "Mass file transfer velocity anomaly", "Hash mismatch on restricted archive",
              "Private key written to cloud folder", "After-hours access to payroll export"]
    inc = [{"id": f"INC-2026-{rnd.randrange(16**4):04X}", "severity": s, "risk_score": sc, "title": t,
            "primary_user": rnd.choice(["analyst_john", "m.patel", "svc_backup"]), "destination_summary": d,
            "status": st, "created_at": now - i * 900}
           for i, (s, sc, t, d, st) in enumerate([
               ("CRITICAL", 92, titles[0], "USB (/media/usb0)", "NEW"), ("HIGH", 71, titles[1], "NETWORK_SHARE", "INVESTIGATING"),
               ("HIGH", 64, titles[2], "USB (/media/usb0)", "NEW"), ("CRITICAL", 88, titles[3], "LOCAL", "CONFIRMED"),
               ("MEDIUM", 41, titles[4], "CLOUD_FOLDER", "NEW"), ("LOW", 18, titles[5], "LOCAL", "INVESTIGATING")])]
    return ev, inc


def _find(name):
    """Find an already-imported backend class (EventRepository, ...) wherever your project defines it."""
    for m in list(sys.modules.values()):
        try:
            o = getattr(m, name, None)
        except Exception:
            continue
        if inspect.isclass(o) and o.__name__ == name:
            return o
    try:
        import database.repositories as repos
        if hasattr(repos, name):
            return getattr(repos, name)
    except Exception:
        pass
    return None


def _buckets(ev, pred, n=24):
    ts = [e["timestamp"] for e in ev if e.get("timestamp")]
    out = [0] * n
    if not ts:
        return out
    lo, span = min(ts), max(max(ts) - min(ts), 1e-6)
    for e in ev:
        if e.get("timestamp") and pred(e):
            out[min(n - 1, int((e["timestamp"] - lo) / span * n))] += 1
    return out


# --------------------------------------------------------------------------- dashboard
class NeoDashboard(QWidget):
    new_incident = Signal(dict)
    KPIS = [("Events monitored", BLUE, lambda e: True), ("Critical threats", SEV["CRITICAL"][0], lambda e: float(e.get("risk_score") or 0) >= 75),
            ("High-risk transfers", SEV["HIGH"][0], lambda e: 50 <= float(e.get("risk_score") or 0) < 75),
            ("Removable USB movements", "#a855f7", lambda e: e.get("destination_type") == "USB"),
            ("Sensitive data alerts", MAGENTA, lambda e: bool(e.get("content_patterns")) and e.get("content_patterns") not in ("[]", "")),
            ("Integrity failures", SEV["MEDIUM"][0], lambda e: e.get("integrity_status") == "MISMATCH")]

    def __init__(self, db=None):
        super().__init__()
        self.db, self._seen = db, set()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        sc = QScrollArea(widgetResizable=True, frameShape=QFrame.NoFrame)
        sc.viewport().setAutoFillBackground(False)
        outer.addWidget(sc)
        body = QWidget()
        sc.setWidget(body)
        v = QVBoxLayout(body)
        v.setContentsMargins(30, 26, 30, 26)
        v.setSpacing(18)

        head = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        h1 = QLabel("Security operations overview")
        h1.setObjectName("h1")
        self.sub = QLabel("Live telemetry, threat scores and incidents that need an analyst.")
        self.sub.setObjectName("sub")
        col.addWidget(h1)
        col.addWidget(self.sub)
        head.addLayout(col, 1)
        btn = QPushButton("Refresh telemetry")
        btn.setObjectName("primary")
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(self.load)
        head.addWidget(btn, 0, Qt.AlignTop)
        v.addLayout(head)

        grid = QGridLayout()
        grid.setSpacing(16)
        self.cards = []
        for i, (t, c, _) in enumerate(self.KPIS):
            k = KpiCard(t, c)
            self.cards.append(k)
            grid.addWidget(k, i // 3, i % 3)
        v.addLayout(grid)

        row = QHBoxLayout()
        row.setSpacing(16)
        g1 = Glass(VIOLET)
        l1 = QHBoxLayout(g1)
        l1.setContentsMargins(22, 18, 22, 18)
        left = QVBoxLayout()
        t1 = QLabel("Threat severity")
        t1.setObjectName("h2")
        self.legend = QLabel()
        self.legend.setTextFormat(Qt.RichText)
        left.addWidget(t1)
        left.addSpacing(8)
        left.addWidget(self.legend)
        left.addStretch()
        self.donut = Donut()
        l1.addLayout(left)
        l1.addWidget(self.donut, 1)
        g2 = Glass(CYAN)
        l2 = QVBoxLayout(g2)
        l2.setContentsMargins(22, 18, 22, 14)
        t2 = QLabel("File transfer velocity")
        t2.setObjectName("h2")
        self.area = AreaChart()
        l2.addWidget(t2)
        l2.addWidget(self.area, 1)
        row.addWidget(g1, 4)
        row.addWidget(g2, 6)
        v.addLayout(row)

        g3 = Glass(MAGENTA)
        l3 = QVBoxLayout(g3)
        l3.setContentsMargins(22, 18, 22, 14)
        t3 = QLabel("Incidents waiting for review")
        t3.setObjectName("h2")
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Incident", "Severity", "Risk", "Title", "User", "Destination", "Status"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.verticalHeader().setDefaultSectionSize(46)
        self.table.setMinimumHeight(330)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.Stretch)
        hh.setStretchLastSection(False)
        for c in (1, 2, 6):
            self.table.setItemDelegateForColumn(c, BadgeDelegate(self.table))
        l3.addWidget(t3)
        l3.addWidget(self.table)
        v.addWidget(g3)
        self.load()

    def _fetch(self):
        E, I = _find("EventRepository"), _find("IncidentRepository")
        if self.db is not None and E and I:
            try:
                ev = [dict(e) for e in E(self.db).get_recent(limit=300)]
                inc = [dict(i) for i in I(self.db).get_all()]
                return ev, inc, False
            except Exception:
                pass
        ev, inc = _demo()
        return ev, inc, True

    def load(self):
        ev, inc, demo = self._fetch()
        self.sub.setText("Showing sample data - backend not connected." if demo else
                         "Live telemetry, threat scores and incidents that need an analyst.")
        for card, (_, _, pred) in zip(self.cards, self.KPIS):
            card.set_value(sum(1 for e in ev if pred(e)), _buckets(ev, pred))
        counts = {k: 0 for k in Donut.ORDER}
        for e in ev:
            counts[str(e.get("severity") or sev_of(e.get("risk_score"))).upper()] = counts.get(
                str(e.get("severity") or sev_of(e.get("risk_score"))).upper(), 0) + 1
        self.donut.set_data(counts)
        self.legend.setText("<br>".join(
            f"<span style='color:{SEV[k][0]};font-size:16px'>&#9679;</span>&nbsp; {k.title()} "
            f"<b style='color:#fff'>&nbsp;{counts[k]}</b>" for k in Donut.ORDER))
        self.area.set_values(_buckets(ev, lambda e: True))

        open_ = [i for i in inc if str(i.get("status", "NEW")).upper() in ("NEW", "INVESTIGATING", "CONFIRMED")] or inc
        open_.sort(key=lambda i: i.get("created_at") or 0, reverse=True)
        ids = {i.get("id") for i in open_}
        if self._seen:
            for i in open_:
                if i.get("id") not in self._seen and str(i.get("severity")).upper() in ("CRITICAL", "HIGH"):
                    self.new_incident.emit(i)
        self._seen = ids
        self.table.setRowCount(0)
        for i in open_[:12]:
            r = self.table.rowCount()
            self.table.insertRow(r)
            vals = [i.get("id"), str(i.get("severity", "")).upper(), i.get("risk_score", 0), i.get("title"),
                    i.get("primary_user"), i.get("destination_summary"), str(i.get("status", "NEW")).upper()]
            for c, val in enumerate(vals):
                self.table.setItem(r, c, QTableWidgetItem("" if val is None else str(val)))


# --------------------------------------------------------------------------- shell widgets
class GradientText(QWidget):
    def __init__(self, text, px=24):
        super().__init__()
        self.text, self.f = text, QFont()
        self.f.setPixelSize(px)
        self.f.setBold(True)
        self.f.setLetterSpacing(QFont.AbsoluteSpacing, .5)
        m = QFontMetrics(self.f)
        self.setFixedSize(m.horizontalAdvance(text) + 4, m.height() + 4)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        path = QPainterPath()
        path.addText(2, QFontMetrics(self.f).ascent() + 2, self.f, self.text)
        g = QLinearGradient(0, 0, self.width(), 0)
        g.setColorAt(0, QColor("#a78bfa"))
        g.setColorAt(.5, QColor(CYAN))
        g.setColorAt(1, QColor("#f472b6"))
        p.fillPath(path, g)


class NavRail(QWidget):
    changed = Signal(int)

    def __init__(self, items):
        super().__init__()
        self.setFixedWidth(240)
        self._y = 0.0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 26, 14, 18)
        lay.setSpacing(4)
        lay.addWidget(GradientText("SentinelDLP"))
        tag = QLabel("Endpoint defense console")
        tag.setObjectName("sub")
        lay.addWidget(tag)
        lay.addSpacing(24)
        self.group, self.btns = QButtonGroup(self), []
        for i, (label, glyph) in enumerate(items):
            b = QPushButton(f"{glyph}   {label}")
            b.setObjectName("nav")
            b.setCheckable(True)
            b.setFixedHeight(46)
            b.setCursor(Qt.PointingHandCursor)
            self.group.addButton(b, i)
            lay.addWidget(b)
            self.btns.append(b)
        lay.addStretch()
        self.group.idClicked.connect(self._pick)
        self._anim = QPropertyAnimation(self, b"pillY", self, duration=420, easingCurve=QEasingCurve.OutBack)
        self.btns[0].setChecked(True)

    def _gy(self):
        return self._y

    def _sy(self, v):
        self._y = v
        self.update()

    pillY = Property(float, _gy, _sy)

    def showEvent(self, e):
        super().showEvent(e)
        QTimer.singleShot(0, lambda: self._sy(float(self.btns[self.group.checkedId()].y())))

    def _pick(self, i):
        self._anim.stop()
        self._anim.setStartValue(self._y)
        self._anim.setEndValue(float(self.btns[i].y()))
        self._anim.start()
        self.changed.emit(i)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.fillRect(self.rect(), QColor(6, 9, 20, 150))
        p.setPen(QColor(255, 255, 255, 18))
        p.drawLine(self.width() - 1, 0, self.width() - 1, self.height())
        r = QRectF(14, self._y, self.width() - 28, 46)
        g = QLinearGradient(r.topLeft(), r.topRight())
        g.setColorAt(0, qc(VIOLET, 120))
        g.setColorAt(1, qc(CYAN, 40))
        p.setPen(QPen(qc("#a78bfa", 110), 1))
        p.setBrush(g)
        p.drawRoundedRect(r, 12, 12)
        bar = QLinearGradient(r.topLeft(), r.bottomLeft())
        bar.setColorAt(0, QColor(CYAN))
        bar.setColorAt(1, QColor(MAGENTA))
        p.setPen(Qt.NoPen)
        p.setBrush(bar)
        p.drawRoundedRect(QRectF(r.left() + 1, r.top() + 11, 3.5, r.height() - 22), 2, 2)


class PulseDot(QWidget):
    def __init__(self, color):
        super().__init__()
        self.c, self.ph = QColor(color), random.random() * 6
        self.setFixedSize(16, 16)
        QTimer(self, interval=50, timeout=self._t).start()

    def _t(self):
        self.ph += .12
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        a = .5 + .5 * math.sin(self.ph)
        halo = QColor(self.c)
        halo.setAlpha(int(90 * (1 - a)))
        p.setPen(Qt.NoPen)
        p.setBrush(halo)
        p.drawEllipse(QPointF(8, 8), 4 + 4 * a, 4 + 4 * a)
        p.setBrush(self.c)
        p.drawEllipse(QPointF(8, 8), 3.5, 3.5)


def _pill(text, color):
    w = QWidget()
    l = QHBoxLayout(w)
    l.setContentsMargins(8, 0, 12, 0)
    l.setSpacing(2)
    l.addWidget(PulseDot(color))
    lab = QLabel(text)
    lab.setStyleSheet(f"color:{color}; font-weight:600;")
    l.addWidget(lab)
    return w


def _make(cls, ctx):
    """Instantiate a legacy view whatever its constructor asks for (db, collector, ...)."""
    try:
        kw = {k: ctx[k] for k in inspect.signature(cls.__init__).parameters if ctx.get(k) is not None}
        return cls(**kw)
    except TypeError:
        for args in ((ctx["db"],), ()):
            try:
                return cls(*args)
            except TypeError:
                continue
        raise


class NeoMainWindow(QMainWindow):
    PAGES = [("Dashboard", "\u25c8"), ("Live telemetry", "\u25c9"), ("Incidents", "\u2691"),
             ("Evidence vault", "\u26c1"), ("Simulator", "\u25b6"), ("Settings", "\u2699")]
    LEGACY = [None, ("events", "EventsView"), ("incidents", "IncidentsView"), ("evidence_viewer", "EvidenceView"),
              ("simulation_view", "SimulationView"), ("settings_view", "SettingsView")]

    def __init__(self, db=None, collector=None, usb_monitor=None, incident_manager=None,
                 alert_manager=None, simulator=None, **extra):
        super().__init__()
        app = QApplication.instance()
        f = QFont()
        f.setFamilies(["Inter", "Segoe UI", "Ubuntu", "Noto Sans", "DejaVu Sans"])
        f.setPointSize(10)
        app.setFont(f)
        app.setStyleSheet(QSS)
        self.setWindowTitle("SentinelDLP \u2014 Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform")
        self.resize(1280, 800)
        self.setMinimumSize(1000, 650)
        self.ctx = dict(db=db, collector=collector, usb_monitor=usb_monitor, incident_manager=incident_manager,
                        alert_manager=alert_manager, simulator=simulator, **extra)
        self._toasts = []

        root = Aurora()
        self.setCentralWidget(root)
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        self.nav = NavRail(self.PAGES)
        self.stack = QStackedWidget()
        h.addWidget(self.nav)
        h.addWidget(self.stack, 1)

        self.dash = NeoDashboard(db)
        self.dash.new_incident.connect(lambda i: self.toast(
            f"New {str(i.get('severity')).title()} incident  {i.get('id')}", SEV.get(str(i.get('severity')).upper(), SEV['LOW'])[0]))
        self.stack.addWidget(self.dash)
        for spec in self.LEGACY[1:]:
            self.stack.addWidget(self._legacy(*spec))

        sb = self.statusBar()
        sb.showMessage("SentinelDLP system operational. Continuous endpoint monitoring engaged.")
        sb.addPermanentWidget(_pill(f"Platform: {sys.platform.upper()} adapter active", CYAN))
        sb.addPermanentWidget(_pill("Database: SQLite WAL online", GREEN))
        sb.addPermanentWidget(_pill("Defensive monitoring active", "#a855f7"))
        self.nav.changed.connect(self._switch)
        QTimer(self, interval=5000, timeout=self._poll).start()

    def _legacy(self, mod, cls):
        try:
            import importlib
            pkg = __package__ or "gui"
            view = _make(getattr(importlib.import_module(f"{pkg}.{mod}"), cls), self.ctx)
        except Exception as exc:
            view = QLabel(f"{cls} unavailable\n{exc}")
            view.setAlignment(Qt.AlignCenter)
            view.setObjectName("sub")
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(26, 24, 26, 24)
        card = Glass(VIOLET, 20)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 14, 14, 14)
        cl.addWidget(view)
        lay.addWidget(card)
        page.view = view
        return page

    def _switch(self, i):
        self.stack.setCurrentIndex(i)
        w = self.stack.currentWidget()
        fx = QGraphicsOpacityEffect(w)
        w.setGraphicsEffect(fx)
        a = QPropertyAnimation(fx, b"opacity", w, duration=260)
        a.setStartValue(0.0)
        a.setEndValue(1.0)
        a.finished.connect(lambda: w.setGraphicsEffect(None))
        a.start(QPropertyAnimation.DeleteWhenStopped)
        self._poll()

    def _poll(self):
        w = self.stack.currentWidget()
        target = w if w is self.dash else getattr(w, "view", w)
        for name in ("load", "refresh", "refresh_data", "load_data", "reload", "update_data"):
            fn = getattr(target, name, None)
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass
                break

    def toast(self, text, accent=VIOLET):
        t = Glass(accent, 14, self)
        lay = QHBoxLayout(t)
        lay.setContentsMargins(20, 14, 20, 14)
        lab = QLabel(text)
        lab.setStyleSheet("font-weight:600;")
        lay.addWidget(lab)
        t.setFixedWidth(min(440, lab.sizeHint().width() + 44))
        t.adjustSize()
        x, y = self.width() - t.width() - 26, 26 + len(self._toasts) * (t.height() + 10)
        fx = QGraphicsOpacityEffect(t)
        t.setGraphicsEffect(fx)
        t.move(x, y - 14)
        t.show()
        t.raise_()
        self._toasts.append(t)
        g = QParallelAnimationGroup(t)
        o = QPropertyAnimation(fx, b"opacity", t, duration=280)
        o.setStartValue(0.0)
        o.setEndValue(1.0)
        m = QPropertyAnimation(t, b"pos", t, duration=360, easingCurve=QEasingCurve.OutCubic)
        m.setStartValue(QPoint(x, y - 14))
        m.setEndValue(QPoint(x, y))
        g.addAnimation(o)
        g.addAnimation(m)
        g.start()

        def bye():
            out = QPropertyAnimation(fx, b"opacity", t, duration=320)
            out.setStartValue(1.0)
            out.setEndValue(0.0)

            def done():
                self._toasts.remove(t)
                t.deleteLater()
            out.finished.connect(done)
            out.start()
        QTimer.singleShot(3800, bye)


if __name__ == "__main__":  # standalone preview with sample data
    app = QApplication(sys.argv)
    win = NeoMainWindow()
    win.show()
    sys.exit(app.exec())
