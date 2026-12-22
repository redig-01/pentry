// Inline the stylesheet so a downloaded report can open without network access.
export const styles = `
:root {
  color-scheme: light;
  --bg: white;
  --ink: #18191b;
  --body: #393c44;
  --muted: #616570;
  --rule: #e1e3e7;
  --hover: #f6f7f8;
  --mark: #5431b7;
  --link: #304eaa;
  --red: #ca3037;
  --orange: #c25517;
  --amber: #b47b07;
  --blue: #376dc2;
  --green: #168451;
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-variant-numeric: tabular-nums;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
@media screen {
  :root:not(.light) {
    color-scheme: dark;
    --bg: #121315;
    --ink: #f2f2f3;
    --body: #c8cacf;
    --muted: #989ca6;
    --rule: #2d3035;
    --hover: #1c1e22;
    --mark: #ae9bff;
    --link: #a9bdff;
    --red: #ff6769;
    --orange: #f59358;
    --amber: #e4b94e;
    --blue: #78a6ef;
    --green: #49c991;
  }
}
* {box-sizing:border-box}
body {margin:0; background:var(--bg); color:var(--body); overflow-wrap:anywhere}
.wrap {width:min(1056px,90%); margin:auto}
header {border-bottom:1px solid var(--rule); color:var(--muted)}
.bar,.bar strong,.actions:not([hidden]),button,h1,h2,.severity {display:flex; align-items:center}
.bar {height:68px; font-size:14px; white-space:nowrap}
.bar strong {font-size:19px; font-weight:650; letter-spacing:-.6px; color:var(--ink); gap:7px}
.bar strong svg {color:var(--mark)}
.crumb::before {content:'/'; margin:0 14px; opacity:.65}
.actions {margin-left:auto; gap:12px}
.icon {width:17px; height:17px; flex:none}
button {gap:8px; color:var(--body); background:none; font:inherit; font-size:13px; font-weight:500; border:0; padding:8px; border-radius:5px; cursor:pointer}
button:hover,summary:hover {background:var(--hover); color:var(--ink)}
button:focus-visible,summary:focus-visible,a:focus-visible {outline:2px solid var(--link); outline-offset:2px}
#theme {margin-right:-8px}
.moon,.light .sun {display:none}
.light .moon {display:block}
main {display:grid; grid-template-columns:minmax(0,1fr) 244px; column-gap:clamp(32px,6vw,90px); padding:52px 0 80px; align-items:start}
.status:not(:only-child) {padding-bottom:37px}
h1,h2,p,dl,dd {margin:0}
h1 {color:var(--ink); font-size:32px; line-height:1.18; font-weight:620; letter-spacing:-1px; gap:13px}
h1 .icon {width:27px; height:27px; stroke:var(--bg); stroke-width:2; border-radius:50%}
.failed {background:var(--red)}
.passed {background:var(--green)}
.incomplete {background:var(--amber)}
code {font: .92em/1.55 "SFMono-Regular",Consolas,"Liberation Mono",monospace}
.status code {display:block; margin:10px 0 0 40px; color:var(--muted)}
.notice {margin:12px 0 0 40px}
aside {padding-top:5px; font-size:14px}
h2 {font-size:15px; font-weight:620; color:var(--ink); letter-spacing:-.15px; gap:10px}
h2 span {color:var(--muted); font-size:14px; font-weight:400}
aside dl {margin:13px 0 32px}
aside dl div {display:flex; align-items:center; justify-content:space-between; gap:6px; margin:9px 0}
dt {color:var(--muted)}
aside dd {text-align:right; color:var(--ink)}
aside h2 span {margin-left:auto}
.critical {--color:var(--red)}
.high {--color:var(--orange)}
.medium {--color:var(--amber)}
.low {--color:var(--blue)}
.info {--color:var(--muted)}
.distribution {height:6px; margin:16px 0; display:flex; gap:3px; border-radius:2px; overflow:hidden}
.distribution span,i {background:var(--color)}
i {display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:9px}
article {min-width:0}
.lead {border-top:1px solid var(--rule)}
.group + .group {margin-top:36px}
.group h2 {padding:0 0 11px; border-bottom:1px solid var(--rule)}
details {border-bottom:1px solid var(--rule)}
summary {list-style:none; cursor:pointer; display:grid; align-items:center; grid-template-columns:16px minmax(0,1fr) auto; gap:12px; padding:15px 8px; margin:0 -8px; color:var(--ink)}
summary::-webkit-details-marker {display:none}
summary strong {font-weight:400}
summary .more {width:14px; color:var(--muted)}
details[open] .more {transform:rotate(90deg)}
details[open] summary strong {font-weight:620; font-size:16px}
.meta {display:flex; align-items:center; gap:20px; color:var(--muted)}
.meta code {font-size:13px; max-width:150px}
.severity {font-size:13px; color:var(--body); min-width:69px}
.detail {padding:0 0 23px 28px}
.detail p {margin:0 0 16px}
.detail dl div {display:grid; grid-template-columns:80px minmax(0,1fr); gap:12px; margin-top:10px}
.detail dt {font-size:14px; font-weight:500}
.request span {color:var(--muted); margin:0 3px}
.proof {display:block; white-space:pre-wrap; overflow-wrap:anywhere; font-size:.86em}
a {color:var(--link); text-decoration:none}
a:hover {text-decoration:underline}
a .icon {width:13px; vertical-align:text-bottom; margin-left:4px}
@media screen and (max-width:900px){
  main {display:block; padding-top:32px}
  aside {margin:36px 0 0; padding:0}
  aside dl {max-width:420px; margin-bottom:18px}
  .status:not(:only-child) {padding-bottom:24px}
  .distribution,aside h2 {max-width:420px}
}
@media screen and (max-width:620px){
  .bar {height:56px}
  .bar strong {font-size:17px}
  .bar strong svg {width:20px}
  .crumb::before {margin:0 9px}
  .actions {gap:2px}
  button {min-height:40px; min-width:40px; justify-content:center}
  .wrap {width:calc(100% - 36px)}
  h1 {font-size:26px; gap:10px}
  h1 .icon {width:23px; height:23px}
  .status code,.notice {margin-left:0}
  .detail {padding-left:26px}
  .detail dl div {display:block}
  .detail dt {margin-bottom:1px}
  summary {gap:4px 10px}
  summary .more {align-self:start; margin-top:3px}
  .meta {grid-column:2; gap:16px; flex-wrap:wrap; row-gap:2px}
  .severity,.meta code {font-size:12px}
  .meta code {max-width:100%}
  .severity {min-width:0}
  .severity i {width:6px; height:6px; margin-right:6px}
}
@media screen and (max-width:385px) {
  #print span {display:none}
}
@media screen and (max-width:315px) {
  .crumb {display:none}
}
@page {margin:14mm 15mm}
@media print {
  .actions:not([hidden]),.more {display:none}
  body {font-size:10.5pt}
  .bar {height:46px}
  .group + .group {margin-top:20px}
  .wrap {width:100%}
  main {display:block; padding:24px 0}
  aside {display:grid; grid-template-columns:1fr 1fr; gap:12mm; margin-top:28px; break-inside:avoid}
  aside dl {margin-bottom:0}
  .status:not(:only-child) {padding-bottom:20px}
  .detail {padding:0 0 15px}
  .detail p {margin:0 0 8px}
  .detail dl div {margin-top:6px}
  summary {grid-template-columns:1fr auto; padding:12px 0; margin:0}
  details {break-inside:avoid}
  h2 {break-after:avoid}
}
`;
