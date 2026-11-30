// Build two Kibana Console requests from the original dashboard and the local 8.19 templates.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const [baseline, outputDir] = process.argv.slice(2);
if (!baseline || !outputDir) throw Error('Usage: node build-console.cjs BASELINE.ndjson NEW_OUTPUT_DIRECTORY');
const root = process.env.KIBANA_HOME || '/usr/share/kibana';
if (require(path.join(root, 'package.json')).version !== '8.19.26') throw Error('Expected Kibana 8.19.26');
const examples = require(path.join(root, 'node_modules/@kbn/home-plugin/server/services/sample_data/data_sets/flights/saved_objects.js')).getSavedObjects();
const examplePanels = JSON.parse(examples.find(o => o.type === 'dashboard').attributes.panelsJSON);
const records = fs.readFileSync(baseline, 'utf8').trim().split(/\r?\n/).map(s => JSON.parse(s));
const dashboard = records.find(o => o.type === 'dashboard');
const view = records.find(o => o.type === 'index-pattern' && o.attributes.title === 'lab5-wazuh-alerts');
const original = JSON.parse(dashboard.attributes.panelsJSON);
if (!view || original.length !== 1 || !dashboard.version || records.at(-1).missingRefCount !== 0)
  throw Error('Use a verified one-panel export with its data view and version.');
const attack = original[0];
if (!JSON.stringify(attack).includes('lab5_scenario.keyword')) throw Error('Unexpected original panel.');
const refs = structuredClone(dashboard.references);

function layout(panel, title, x, y, w, h) {
  panel.title = title;
  panel.gridData = { x, y, w, h, i: panel.panelIndex };
  return panel;
}
function newLens(template) {
  const panel = structuredClone(template);
  panel.panelIndex = randomUUID();
  delete panel.panelRefName;
  delete panel.version;
  const attrs = panel.embeddableConfig.attributes;
  for (const r of attrs.references) {
    if (r.type !== 'index-pattern') throw Error('Unexpected template dependency');
    r.id = view.id;
    refs.push({ ...r, name: panel.panelIndex + ':' + r.name });
  }
  return panel;
}
function columns(panel) {
  return Object.values(Object.values(panel.embeddableConfig.attributes.state.datasourceStates.formBased.layers)[0].columns);
}
function label(column, text) {
  column.label = text;
  column.customLabel = true;
}
function named(panel) { return panel.title || panel.embeddableConfig?.attributes?.title; }
const metric = newLens(examplePanels.find(p => named(p) === '[Flights] Total Flights'));
label(columns(metric).find(c => c.operationType === 'count'), 'Alerts');
const severity = newLens(examplePanels.find(p => p.embeddableConfig?.attributes?.visualizationType === 'lnsPie'));
const donut = severity.embeddableConfig.attributes.state.visualization;
donut.shape = 'donut';
donut.layers[0].numberDisplay = 'value';
const levels = columns(severity).find(c => c.operationType === 'terms');
levels.sourceField = 'rule.level';
levels.dataType = 'number';
levels.params.otherBucket = false;
label(levels, 'Wazuh severity level');
const rule = newLens(attack);
const ruleColumn = columns(rule).find(c => c.operationType === 'terms');
ruleColumn.sourceField = 'rule.id.keyword';
ruleColumn.params.otherBucket = false;
label(ruleColumn, 'Wazuh rule ID');
label(columns(attack).find(c => c.operationType === 'terms'), 'Detection scenario');
const timeline = newLens(examplePanels.find(p => named(p) === '[Flights] Flight count'));
const histogram = columns(timeline).find(c => c.operationType === 'date_histogram');
histogram.sourceField = '@timestamp';
histogram.params.interval = '3h';
label(histogram, 'Event time (3-hour intervals)');
const line = timeline.embeddableConfig.attributes.state.visualization;
line.preferredSeriesType = line.layers[0].seriesType = 'line';
line.legend.isVisible = false;
line.axisTitlesVisibilitySettings.x = line.axisTitlesVisibilitySettings.yLeft = true;
const evidenceId = 'lab5-incident-evidence-' + dashboard.id;
const exampleSearch = examples.find(o => o.type === 'search');
const evidence = structuredClone(exampleSearch.attributes);
evidence.title = 'Incident Evidence Table';
evidence.columns = ['@timestamp','rule.id','rule.description','rule.level','lab5_scenario','data.srcip','syscheck.path'];
evidence.sort = [['@timestamp', 'desc']];
const searchPanel = structuredClone(examplePanels.find(p => p.type === 'search' && p.panelRefName));
searchPanel.panelIndex = randomUUID();
searchPanel.panelRefName = 'panel_' + searchPanel.panelIndex;
delete searchPanel.version;
refs.push({type: 'search', id: evidenceId, name: searchPanel.panelRefName});
const panels = [
  layout(metric, 'Total Detected Security Alerts', 0, 0, 16, 10),
  layout(severity, 'Alert Distribution by Severity Level', 16, 0, 32, 10),
  layout(attack, 'Security Alerts by Attack Type', 0, 10, 24, 13),
  layout(rule, 'Detection Frequency by Wazuh Rule', 24, 10, 24, 13),
  layout(timeline, 'Security Event Timeline', 0, 23, 19, 16),
  layout(searchPanel, 'Incident Evidence Table', 19, 23, 29, 16)
];
const updates = {
  attributes: {
    panelsJSON: JSON.stringify(panels), timeRestore: true,
    timeFrom: '2026-11-28T23:00:00.000Z', timeTo: '2026-11-30T22:59:59.999Z',
    description: 'Historical Wazuh alerts collected on 29–30 November 2026.'
  },
  references: refs, version: dashboard.version
};
fs.mkdirSync(outputDir, {mode: 0o700});
function request(filename, route, body) {
  fs.writeFileSync(path.join(outputDir, filename), route + '\n' + JSON.stringify(body) + '\n', { flag: 'wx', mode: 0o600 });
}
request('01-evidence.console', 'POST kbn:/api/saved_objects/search/' + evidenceId,
  {attributes: evidence, references: exampleSearch.references.map(r => ({ ...r, id: view.id }))});
request('02-dashboard.console', 'PUT kbn:/api/saved_objects/dashboard/' + dashboard.id, updates);
