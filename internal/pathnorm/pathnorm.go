// Package pathnorm は、判定に使うパスを 1 つの形にそろえる。
//
// 後ろの Web サーバー（nginx・Apache など）は // を 1 つにまとめ、/./ や /../ を解いてから場所を決める。
// 守りの側が届いたままの文字列で照合すると、//admin/ や /./admin/ と書くだけで /admin の決まりから外れ、
// /static/../admin/ と書けば /static を許可する決まりに当たってしまう。判定の前にここで同じ形にする。
// 後ろへ送るリクエストは書き換えない（そろえるのは判定だけ）。
package pathnorm

import "strings"

// Clean は // をまとめ、. と .. を解き、区切りごとの ;〜（Tomcat などのパスの引数）を落とす。
// 大文字・小文字は変えない（後ろのサーバーが区別するため）。末尾の / は残す。
func Clean(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' { // "*"（OPTIONS *）など
		return p
	}
	if !strings.Contains(p, "//") && !strings.Contains(p, "/.") && !strings.Contains(p, ";") {
		return p // ほとんどのリクエストはここで終わる（割り当てなし）
	}
	segs := strings.Split(p, "/")
	out := make([]string, 0, len(segs))
	dir := strings.HasSuffix(p, "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			s = s[:j]
		}
		switch s {
		case "", ".":
			if i == len(segs)-1 {
				dir = true
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if i == len(segs)-1 {
				dir = true
			}
		default:
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "/"
	}
	c := "/" + strings.Join(out, "/")
	if dir {
		c += "/"
	}
	return c
}
