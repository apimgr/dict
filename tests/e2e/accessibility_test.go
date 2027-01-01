//go:build e2e

package e2e

import (
	"context"
	"testing"

	"github.com/chromedp/chromedp"
)

type axeViolationSummary struct {
	ID      string   `json:"id"`
	Impact  string   `json:"impact"`
	Help    string   `json:"help"`
	Count   int      `json:"count"`
	Targets []string `json:"targets"`
	Details []string `json:"details"`
}

func assertAxeAccessibility(t *testing.T, ctx context.Context, page, theme, language string, viewport int64) {
	t.Helper()
	loaded, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("typeof window.axe?.run==='function'"))
	if err != nil || !loaded {
		t.Fatalf("inject vendored axe-core on %s page at %d px in %s/%s: loaded=%t, err=%v", page, viewport, theme, language, loaded, err)
	}
	violations, err := chromedp.Run(ctx, chromedp.Evaluate[[]axeViolationSummary](`(async()=>{
		const result = await window.axe.run(document, {
			runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']}
		});
		return result.violations.map(violation => ({
			id: violation.id,
			impact: violation.impact || '',
			help: violation.help,
			count: violation.nodes.length,
			targets: violation.nodes.slice(0, 4).map(node => node.target.join(' ')),
			details: violation.nodes.slice(0, 4).map(node => node.failureSummary || '')
		}));
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("run vendored axe-core on %s page at %d px in %s/%s: %v", page, viewport, theme, language, err)
	}
	if len(violations) != 0 {
		t.Errorf("axe-core found WCAG violations on %s page at %d px in %s/%s: %#v", page, viewport, theme, language, violations)
	}
	overlaps, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`(() => {
		const candidates = new Set(Array.from(document.querySelectorAll('h1,h2,h3,h4,p,label,button,a,th,td,dt,dd,li,input,select,textarea,[role="switch"],[role="radio"],[role="tab"]')));
		const visible = element => {
			const style = getComputedStyle(element);
			const rect = element.getBoundingClientRect();
			return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0 && !element.closest('#toast-container,#banner-dock');
		};
		const boxes = new Map();
		for (const element of candidates) {
			if (visible(element)) boxes.set(element, Array.from(element.getClientRects()));
		}
		const overlaps = [];
		for (const parent of document.querySelectorAll('body *')) {
			const siblings = Array.from(parent.children).filter(element => boxes.has(element));
			for (let leftIndex = 0; leftIndex < siblings.length; leftIndex++) {
				for (let rightIndex = leftIndex + 1; rightIndex < siblings.length; rightIndex++) {
					const intersects = boxes.get(siblings[leftIndex]).some(left => boxes.get(siblings[rightIndex]).some(right => left.right > right.left + 1 && right.right > left.left + 1 && left.bottom > right.top + 1 && right.bottom > left.top + 1));
					if (intersects) {
						overlaps.push(siblings[leftIndex].tagName.toLowerCase() + '.' + String(siblings[leftIndex].className || '') + ' overlaps ' + siblings[rightIndex].tagName.toLowerCase() + '.' + String(siblings[rightIndex].className || ''));
						if (overlaps.length >= 10) return overlaps;
					}
				}
			}
		}
		return overlaps;
	})()`))
	if err != nil {
		t.Fatalf("inspect content overlap on %s page at %d px in %s/%s: %v", page, viewport, theme, language, err)
	}
	if len(overlaps) != 0 {
		t.Errorf("text or interactive boxes overlap on %s page at %d px in %s/%s: %v", page, viewport, theme, language, overlaps)
	}
	spacingViolations, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`(() => {
		const violations = [];
		for (const parent of document.querySelectorAll('body *')) {
			const blocks = Array.from(parent.children).filter(element => element.matches('.section-card, .form-actions') && getComputedStyle(element).display !== 'none');
			for (let leftIndex = 0; leftIndex < blocks.length; leftIndex++) {
				for (let rightIndex = leftIndex + 1; rightIndex < blocks.length; rightIndex++) {
					const left = blocks[leftIndex].getBoundingClientRect();
					const right = blocks[rightIndex].getBoundingClientRect();
					const overlapX = left.right > right.left && right.right > left.left;
					const overlapY = left.bottom > right.top && right.bottom > left.top;
					const horizontalGap = right.left >= left.right ? right.left - left.right : left.left >= right.right ? left.left - right.right : 0;
					const verticalGap = right.top >= left.bottom ? right.top - left.bottom : left.top >= right.bottom ? left.top - right.bottom : 0;
					const gap = overlapX ? verticalGap : overlapY ? horizontalGap : Math.hypot(horizontalGap, verticalGap);
					if (gap < 23.5) {
						violations.push(blocks[leftIndex].className + ' to ' + blocks[rightIndex].className + ': ' + Math.round(gap) + 'px');
						if (violations.length >= 10) return violations;
					}
				}
			}
		}
		return violations;
	})()`))
	if err != nil {
		t.Fatalf("inspect card and action spacing on %s page at %d px in %s/%s: %v", page, viewport, theme, language, err)
	}
	if len(spacingViolations) != 0 {
		t.Errorf("%s page violates the 24px card/action spacing rule at %d px in %s/%s: %v", page, viewport, theme, language, spacingViolations)
	}
}
