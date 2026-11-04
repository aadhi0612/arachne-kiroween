exports.render = (tpl, ctx) => Object.entries(ctx).reduce((t,[k,v]) => t.split('{{'+k+'}}').join(String(v)), tpl);
