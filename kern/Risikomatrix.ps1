# Risikomatrix: rechnet aus Schwere und Wahrscheinlichkeit den Score und die Stufe aus.
#   Score = Schwere x Wahrscheinlichkeit (1 bis 25)
#   20-25 Kritisch | 10-16 Hoch | 5-9 Mittel | 1-4 Niedrig

function Get-Risiko {
    param(
        [ValidateRange(1, 5)] [int]$Schwere,
        [ValidateRange(1, 5)] [int]$Wahrscheinlichkeit
    )

    # Score ausrechnen und in $score speichern
    $score = $Schwere * $Wahrscheinlichkeit


    # Stufe festlegen und in $stufe speichern (if / elseif / else)
    if ($score -ge 20) {
        $stufe = 'Kritisch'
    }
    elseif ($score -ge 10) {
        $stufe = 'Hoch'
    }
    elseif ($score -ge 5) {
        $stufe = 'Mittel'
    }
    else {
        $stufe = 'Niedrig'
     }


    [PSCustomObject]@{
        Score = $score
        Stufe = $stufe
    }
}
