package dashboards

// The widths in px of the printable ASCII characters, from the space to the
// tilde, in Inter UI at 14 px, the font of the dashboard's tables (OpenSearch
// Dashboards' inter_ui fonts). Each is the wider of the font's advance and
// Chromium's hinted canvas width on Linux, which rounds to whole pixels,
// sometimes down. A string's width is at most the sum of its characters;
// kerning only takes width away.
var interRegular14 = [95]float64{
	4, 4, 6, 9, 9, 11.38, 9, 3.11, 5.08, 6, 7, 8.99, 4, 6.45, 4, 5, 9, 6.13,
	8.48, 8.91, 9, 9, 9, 9, 9, 9, 4, 3.92, 9, 10, 9, 8, 14, 9.47, 9.11, 10.19,
	10.07, 8.38, 8.22, 11, 10.37, 3.7, 8, 9.13, 7.88, 13, 10.54, 11, 9, 11, 9,
	9, 10, 10.39, 9.47, 13.29, 9, 9.31, 9, 5.08, 5.02, 5.08, 7, 6.33, 7, 8, 9,
	8, 9, 9, 6, 9, 8.28, 3.33, 3.33, 7.62, 3.33, 12.18, 8.2, 9, 9, 9, 5.37,
	7.32, 6, 8.14, 8, 11.38, 8, 8, 8, 5.08, 5, 5.08, 9,
}

var interSemiBold14 = [95]float64{
	3.48, 4.33, 6, 9.01, 9.09, 12, 10, 4, 5.51, 5.51, 7.61, 9.28, 4.14, 7,
	4.07, 5.3, 10, 7, 9, 10, 10, 9, 10, 9, 10, 10, 4.07, 4.12, 9.28, 9.28,
	9.28, 8, 14, 10.14, 9.21, 11, 10.15, 8.51, 8.2, 11, 10.42, 4, 9, 9.48, 8,
	13, 10.38, 11, 9.01, 11, 9.11, 9.09, 10, 10.28, 10.14, 14.1, 10, 10, 10,
	6, 6, 5.51, 7, 7, 7, 9, 9, 8.09, 9, 9, 7, 9, 9, 4, 4, 8, 4, 12.57, 9, 9,
	9, 9, 6, 8, 6, 9, 8.07, 12, 8, 8.07, 8, 6, 6, 6, 10,
}
