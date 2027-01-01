//go:build e2e

package e2e

import (
	"context"
	"testing"

	"github.com/chromedp/chromedp"
)

func assertLayoutStress(t *testing.T, ctx context.Context, page string) {
	t.Helper()
	result, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Viewport    float64 `json:"viewport"`
		LayoutWidth float64 `json:"layoutWidth"`
		ScrollWidth float64 `json:"scrollWidth"`
		Left        float64 `json:"left"`
		Right       float64 `json:"right"`
		ListCounts  []int   `json:"listCounts"`
		Overflowing []string `json:"overflowing"`
		Scrolling   []string `json:"scrolling"`
	}](`(() => {
		document.documentElement.style.setProperty('font-size', '200%', 'important');
		const main = document.querySelector('#main-content');
		const section = document.createElement('section');
		section.className = 'section-card stack';
		const title = document.createElement('h2');
		title.textContent = 'Layout stress fixture';
		section.append(title);
		const values = [
			['Onion address', 'a'.repeat(56) + '.onion'],
			['API token', 't'.repeat(64)],
			['Long name', 'n'.repeat(64)],
			['Long translation', 'إرشادات القاموس للمستخدمين '.repeat(8)]
		];
		for (const [label, value] of values) {
			const row = document.createElement('p');
			const name = document.createElement('span');
			name.textContent = label + ': ';
			const content = document.createElement('code');
			content.className = 'long-string';
			content.textContent = value;
			row.append(name, content);
			section.append(row);
		}
		const counts = [0, 1, 25];
		for (const count of counts) {
			const list = document.createElement('ul');
			list.className = 'data-list';
			for (let index = 0; index < count; index++) {
				const item = document.createElement('li');
				item.textContent = 'Reference item ' + (index + 1);
				list.append(item);
			}
			section.append(list);
		}
		main.append(section);
		const rect = section.getBoundingClientRect();
		return {
			viewport: window.innerWidth,
			layoutWidth: document.documentElement.clientWidth,
			scrollWidth: document.documentElement.scrollWidth,
			left: rect.left,
			right: rect.right,
			listCounts: Array.from(section.querySelectorAll('ul')).map(list => list.children.length),
			overflowing: Array.from(document.querySelectorAll('body *')).filter(element => {
				const rect = element.getBoundingClientRect();
				return rect.left < -1 || rect.right > document.documentElement.clientWidth + 1;
			}).slice(0, 12).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + Math.round(element.getBoundingClientRect().right)),
			scrolling: Array.from(document.querySelectorAll('html, body, body *')).filter(element => element.scrollWidth > element.clientWidth + 1).slice(0, 12).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + element.clientWidth + '/' + element.scrollWidth)
		};
	})()`))
	if err != nil {
		t.Fatalf("apply 200%% text, long-value and list-size stress to %s page: %v", page, err)
	}
	if result.ScrollWidth > result.LayoutWidth || result.Left < -1 || result.Right > result.LayoutWidth+1 {
		t.Errorf("%s page fails 200%% text and long-value stress: viewport=%.0f scrollWidth=%.0f section=%.0f..%.0f elements=%v scrolling=%v", page, result.Viewport, result.ScrollWidth, result.Left, result.Right, result.Overflowing, result.Scrolling)
	}
	if len(result.ListCounts) != 3 || result.ListCounts[0] != 0 || result.ListCounts[1] != 1 || result.ListCounts[2] != 25 {
		t.Errorf("%s page stress list sizes = %v, want [0 1 25]", page, result.ListCounts)
	}
}
