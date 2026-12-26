// The styles that every page shares, in the order of their cascade.
//
// The build splits the stylesheets by route: what several routes import goes
// into one shared file, and the rest into a file for each route. Rules
// outside a cascade layer (site.css and the diagrams here, and a few
// components) win over one another by their place, so the place has to be the
// same on every page. The document of each kind of page therefore imports
// this file before anything else: the shared file is then the first
// stylesheet of the page and starts with these files in this order.
//
// The order of the layers does not depend on this file: Head.astro names
// the layers before the first stylesheet. scripts/check-css.mjs fails when a
// built page has either in another way.
import '../styles/tokens.css';
import '../styles/site.css';
import '../diagrams/diagrams.css';
import '../diagrams/agent-proxy-endpoints.css';
import '../diagrams/agent-proxy-request.css';
import '../diagrams/agent-proxy-stream.css';
import '../diagrams/async-sleep.css';
import '../diagrams/build-layout.css';
import '../diagrams/filter-chain.css';
import '../diagrams/request-phases.css';
import '../diagrams/worker-lifetime.css';
import './styles/props.css';
import './styles/reset.css';
import './styles/asides.css';
import './styles/util.css';
import './styles/anchor-links.css';
