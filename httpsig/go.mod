module github.com/jc-lab/noiseauth/httpsig

go 1.27.0

require (
	github.com/jc-lab/noiseauth v0.0.0-00010101000000-000000000000
	github.com/yaronf/httpsign v0.6.5
)

require (
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/lestrrat-go/dsig v1.4.0 // indirect
	github.com/lestrrat-go/jwx/v4 v4.6.0 // indirect
	github.com/lestrrat-go/option/v3 v3.0.0-alpha1 // indirect
	golang.org/x/crypto v0.0.0-20210322153248-0c34fe9e7dc2 // indirect
	golang.org/x/sys v0.0.0-20201119102817-f84b799fce68 // indirect
)

// Development against the core module in this repository. Consumers ignore
// replace directives: before tagging httpsig/vX.Y.Z, bump the require above
// to a released core version. It must be newer than v0.0.1, which still
// contained this package (requiring it causes "ambiguous import" errors).
replace github.com/jc-lab/noiseauth => ../
