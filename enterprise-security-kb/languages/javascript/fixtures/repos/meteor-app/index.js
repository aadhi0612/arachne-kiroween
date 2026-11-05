const t = require('acme-templ');
exports.greet = (n) => t.render('Hello {{name}}', {name: n});
