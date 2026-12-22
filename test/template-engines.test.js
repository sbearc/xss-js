import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fingerprintEngines, inertEngineProbes, ENGINES } from '../src/injection/template-engines.js';

const top = (text) => fingerprintEngines(text)[0];

test('fingerprints all 7 template engines passively', () => {
  assert.equal(ENGINES.length, 7);
  assert.equal(top('from jinja2 import Template\nTemplate(name).render()').engine, 'Jinja2');
  assert.equal(top('<?php $twig = new \\Twig\\Environment($loader); echo $twig->render("page.twig");').engine, 'Twig');
  assert.equal(top('const nunjucks = require("nunjucks"); nunjucks.renderString(tpl, ctx);').engine, 'Nunjucks');
  assert.equal(top('const tpl = Handlebars.compile(source); {{{rawHtml}}}').engine, 'Handlebars');
  assert.equal(top('const ejs = require("ejs"); ejs.render(tpl); <%= name %>').engine, 'EJS');
  assert.equal(top('const pug = require("pug"); pug.renderFile("page.pug"); p #{name}').engine, 'Pug');
  assert.equal(top('import freemarker.template.*; <#assign x = 1> ${user.name}').engine, 'Freemarker');
});

test('confidence levels and no-signal case', () => {
  assert.equal(top('from jinja2 import Template; render_template("a.jinja2")').confidence, 'high');
  assert.ok(fingerprintEngines('plain text, no templates here').every((e) => e.confidence === 'none'));
});

test('inert engine probes: bare marker identifier only', () => {
  const { marker, probes } = inertEngineProbes();
  assert.equal(probes.length, 7);
  for (const p of probes) {
    assert.ok(p.probe.includes(marker), p.engine);
    assert.doesNotMatch(p.probe, /\d+\s*\*\s*\d+|\.|\(|__/, p.engine);
  }
});
