//go:build e2e

package e2e

type layoutViewport struct {
	width  int64
	height int64
}

var layoutViewports = []layoutViewport{
	{320, 640},
	{375, 812},
	{390, 844},
	{639, 800},
	{640, 800},
	{767, 900},
	{768, 1024},
	{820, 1180},
	{1023, 900},
	{1024, 768},
	{1200, 900},
	{1279, 900},
	{1280, 800},
	{1440, 900},
	{1920, 1080},
}

const disableOverflowBackstop = `(() => {
	for (const element of [document.documentElement, document.body]) {
		element.style.setProperty('overflow-x', 'visible', 'important');
	}
	return true;
})()`
