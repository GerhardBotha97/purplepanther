package codegraph

import "math"

var goldenAngle = math.Pi * (3 - math.Sqrt(5))

// subsystemAnchor places subsystems on a shallow tilted ring so every
// subsystem stays visible in a single 3D overview.
func subsystemAnchor(index, total int) [3]float64 {
	if total <= 1 {
		return [3]float64{0, 0, 0}
	}
	angle := 2 * math.Pi * float64(index) / float64(total)
	radius := 14 + 2.4*float64(total)
	y := 3.6 * math.Sin(float64(index)*1.9)
	return roundPosition([3]float64{radius * math.Cos(angle), y, radius * math.Sin(angle)})
}

// fibonacciUnit returns a deterministic unit vector on a sphere.
func fibonacciUnit(index, total int) [3]float64 {
	if total <= 1 {
		return [3]float64{0.62, 0.25, 0.74}
	}
	y := 1 - 2*(float64(index)+0.5)/float64(total)
	r := math.Sqrt(math.Max(0, 1-y*y))
	theta := goldenAngle * float64(index)
	return [3]float64{r * math.Cos(theta), y, r * math.Sin(theta)}
}

func addScaled(origin [3]float64, direction [3]float64, scale float64) [3]float64 {
	return roundPosition([3]float64{
		origin[0] + direction[0]*scale,
		origin[1] + direction[1]*scale,
		origin[2] + direction[2]*scale,
	})
}

func roundPosition(p [3]float64) [3]float64 {
	for i, v := range p {
		r := math.Round(v*100) / 100
		if math.Abs(r) < 0.005 {
			r = 0
		}
		p[i] = r
	}
	return p
}
