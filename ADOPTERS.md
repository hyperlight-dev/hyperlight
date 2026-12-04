# Adopters of Hyperlight

This file lists organizations that use Hyperlight and its [related projects](https://github.com/hyperlight-dev/hyperlight#related-projects). It gives the community, TOC, and prospective adopters a view of the project's adoption.

## Adopters

Adopters can fall into one or more of these categories:

| Type | Description |
| ---- | ----------- |
| CNCF End-User Member | Organizations that are [CNCF End-User members](https://www.cncf.io/people/end-user-community/) and use Hyperlight internally |
| End-User Organization | Organizations (not CNCF End-User members) that use Hyperlight internally or build upon it but do not sell it externally as a service |
| Service Provider | Organizations that package Hyperlight as a core component of a service offering (cloud providers, SaaS, managed services) |
| Project | Open source projects that integrate with or depend on Hyperlight |
| Consultancy | Organizations that help others develop solutions with Hyperlight |

**Adoption Level:** Production, Dev/Test, Trialing, Evaluating

For the full definition of an adopter, see the [CNCF TOC FAQ](https://github.com/cncf/toc/blob/main/FAQ.md#what-is-the-definition-of-an-adopter).

## Adopters list

_Add your organization below. Adoption level and type are optional._

| Organization | Type | Adoption Level | Description |
| ------------ | ---- | -------------- | ----------- |
| [Microsoft Agent Framework](https://github.com/microsoft/agent-framework) | Project | | Framework for building AI agents. The [`agent-framework-hyperlight`](https://pypi.org/project/agent-framework-hyperlight/) (Python) and [`Microsoft.Agents.AI.Hyperlight`](https://www.nuget.org/packages/Microsoft.Agents.AI.Hyperlight) (.NET) packages use Hyperlight to run model-generated code in sandboxes, mainly for CodeAct/CodeMode scenarios. |
|              |      |                |             |
| Microsoft | Service Provider | Production | [Azure Front Door edge actions](https://learn.microsoft.com/azure/frontdoor/edge-actions) runs custom JavaScript in Hyperlight micro VMs. |
|              |      |                |             |

## Adding your organization

To add your organization, submit a pull request that adds a row to the table above. If your organization must remain anonymous, you can list its industry instead of its name (e.g., "Fortune 500 Financial Services").

If your organization is also featured in a [TAB Reference Architecture](https://github.com/cncf/tab/blob/main/process/reference-architectures.md), note that in the description.
