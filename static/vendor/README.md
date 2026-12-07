# Vendored geo library

`geo.lib.js` is a minified IIFE bundle of d3-geo 3 and topojson-client 3, exposed as `window.NetReconGeoLib`.
It is served from this origin so the self only CSP stays intact.

Rebuild:

```bash
npm i d3-geo@3 topojson-client@3 esbuild
cat > entry.js <<'JS'
import { geoOrthographic, geoPath, geoGraticule10, geoContains, geoDistance, geoInterpolate, geoCentroid, geoArea } from "d3-geo";
import { feature, mesh } from "topojson-client";
window.NetReconGeoLib = { geoOrthographic, geoPath, geoGraticule10, geoContains, geoDistance, geoInterpolate, geoCentroid, geoArea, feature, mesh };
JS
npx esbuild entry.js --bundle --minify --format=iife --legal-comments=eof --outfile=geo.lib.js
```

Country data in `static/data/countries-110m.json` comes from world-atlas 2 (Natural Earth, public domain).
Licenses sit next to each file.
