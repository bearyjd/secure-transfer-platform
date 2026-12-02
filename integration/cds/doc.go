// Package cds is the platform's client of the cross-domain device's file spool:
// SOURCE submits a package into a flow directory of the ingress spool and asks
// how far it got; a gateway receives packages from an egress spool.
//
// The contracts are clapet/docs/CDS-INTEGRATION.md (the spool),
// docs/CDS-INTEGRATION.md (how the platform uses it) and docs/ACCEPTANCE.md
// section 4 (the order of the checks and their codes).
//
// A package is opaque bytes. This package reads no record, verifies no
// signature and uses no clock: whether a package is authentic, and whether its
// signed route and transfer id are the right ones, is for gateways and
// receivers to judge. Nothing here says that anything was delivered. Submitted
// to the device is not delivered; only a valid signed receipt shows delivery.
//
// The size limit is the one the caller gives. There is no default.
//
// # What a deployment has to provide
//
//   - route-high/ and route-low/ are two separate directories, for the adapter
//     and for the device: no flow directory, sent/ or rejected/ of one leads, by
//     a link or a mount, to one of the other's. Submit refuses a route
//     (FLOW_UNAVAILABLE) when it sees any of those three names of the other route
//     lead to the flow directory of the route asked for, or to its sent/ or
//     rejected/, and when any of the six is a link that cannot be followed,
//     wherever it points. For a LOW submission that includes its own sent/ or
//     rejected/ being a link to one of the HIGH flow; the HIGH case of that is a
//     fault, with nothing submitted, unless the LOW names lie inside the HIGH flow
//     directory (route-low a link to a directory under route-high, and
//     route-high's sent/ and rejected/ leading there): that is the refusal. It
//     looks when called, from the caller's own view: a mount only the device has,
//     a change made later, a directory deeper than these, or one directory that
//     the file system shows as two is not
//     seen. TransferStatus does not look: in a spool that breaks this, an entry
//     it reads may be the other flow's.
//   - A flow directory takes packages written by one user and read by the
//     device. A submitted file is created with mode 0640, less the process's
//     umask, so the device needs to be that user or in the file's group.
//   - A received file is a new file, mode 0600, owned by the receiving user.
//   - The quarantine directory is on the same file system, and the same mount,
//     as the egress spool: a refused entry is renamed there, never copied.
//     Otherwise it stays in the spool and every run reports a fault for it.
//   - The destination and its file system support hard links.
//   - One call locks the directories it changes against other calls of this
//     package (flock). The lock binds nobody else.
//
// A run that is killed may leave a temporary file, named
// ".<transfer id>.pkg.stp.tmp", in a flow or destination directory. The device
// and Receive ignore such a name. The next call that writes the same transfer id
// there replaces it. That name is the adapter's own: a caller must not keep a
// package under it.
package cds
