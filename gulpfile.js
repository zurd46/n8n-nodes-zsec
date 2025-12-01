const { src, dest } = require('gulp');

// Copy icon files to dist folder
function buildIcons() {
  return src('nodes/**/*.{svg,png}')
    .pipe(dest('dist/nodes'));
}

exports['build:icons'] = buildIcons;
exports.default = buildIcons;
